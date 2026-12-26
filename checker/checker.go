// Package checker manages proxy validation using a bounded worker pool,
// public IP detection, and public proxy list fetching.
package checker

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxymachine/config"
	"proxymachine/db"
	"proxymachine/pkg/checkservice"
	"proxymachine/pkg/socks"
)

// maxListBytes caps how much of a public proxy-list response we read, so a single
// hostile/huge source can't OOM the checker.
const maxListBytes = 8 << 20 // 8 MiB

// canary is a PLAINTEXT-HTTP integrity probe: fetch url through the proxy and check the body
// is what it should be. A content-injecting proxy / captive portal returns its own HTML
// instead → ok() fails → the proxy is rejected. Fetched over http (not https) precisely
// because injection happens on plaintext, which our https validation can't observe.
type canary struct {
	url string
	ok  func(body string) bool
}

// honeypotCanaries are tried in order; the FIRST that responds (200) decides. amazonaws /
// icanhazip return just the caller's IP over plain HTTP and are highly reliable, so the
// check rarely no-ops (the earlier httpbin-only canary was often unreachable through a proxy
// and thus toothless). A captive portal returns HTML → not a valid IP → tampering.
var honeypotCanaries = []canary{
	{"http://checkip.amazonaws.com", isPlainIP},
	{"http://icanhazip.com", isPlainIP},
	{"http://httpbin.org/base64/cHJveHltYWNoaW5lLWNhbmFyeQ==", func(b string) bool { return strings.TrimSpace(b) == "proxymachine-canary" }},
}

// isPlainIP reports whether body is a single line that parses as an IP (what a clean IP-echo
// returns) — false for the HTML an injector/captive-portal serves.
func isPlainIP(body string) bool {
	return net.ParseIP(strings.TrimSpace(body)) != nil
}

// userAgent is sent on every checker HTTP request. Go's default "Go-http-client/1.1" is
// widely blocked by CDNs/anti-bot gateways (e.g. httpbin returns 503 to it while curl gets
// 200) — a browser-like UA gets the harvest/self-IP requests through.
const userAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"

var (
	// publicIPURLs / proxyTestURLs are tried IN ORDER with failover, so one flaky provider
	// (httpbin 503s constantly) can't stall the whole pipeline. Self-IP endpoints echo our
	// own address; proxy-test endpoints echo the ORIGIN as seen through the proxy (compared
	// != self-IP for anonymity). httpbin's /ip also reflects the X-Forwarded-For chain,
	// which catches transparent-proxy leaks — kept in the list for that.
	publicIPURLs = []string{
		"https://api.ipify.org",
		"https://checkip.amazonaws.com",
		"https://icanhazip.com",
		"https://ifconfig.me/ip",
		"https://httpbin.org/ip",
	}
	// The anonymity classifier MUST run over PLAINTEXT http: only when the proxy FORWARDS an
	// http request can it add Via/X-Forwarded-For that the target reflects — over https the
	// proxy CONNECT-tunnels the request inside TLS and cannot touch headers, so every proxy
	// would look "elite" (a false positive). So http://httpbin.org/get is first (reflects
	// headers → real elite/anonymous/transparent tier). The https IP-echoes are liveness
	// fallbacks only (origin != self, but tier left "unknown") for when the plaintext probe
	// is unreachable/injected.
	proxyTestURLs = []string{
		"http://httpbin.org/get",
		"https://api.ipify.org",
		"https://checkip.amazonaws.com",
	}
	// publicProxyURLs are re-verified public lists (live + substantial + maintained as of
	// 2026-06). Each source's TYPE is inferred from its URL by getProxyType. The checker
	// validates http/socks5/socks4 (see testableTypes). proxifly serves "scheme://ip:port",
	// which normalizeProxyLine strips.
	publicProxyURLs = []string{
		// http (bare ip:port)
		"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
		"https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
		"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
		// http (scheme://ip:port — normalized)
		"https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
		// NOTE: no public "https proxy" list is included. Files named proxies-https.txt
		// actually contain plaintext HTTP proxies that merely SUPPORT CONNECT/HTTPS tunneling
		// — they are not TLS-to-proxy servers, so validating them as type=https (a TLS
		// handshake to the proxy) fails for essentially all of them. Such proxies belong in
		// the http pool, and http proxies already serve HTTPS traffic via CONNECT (the relay
		// does this automatically). The type=https path (with InsecureSkipVerify on the proxy
		// hop) remains for genuine TLS-to-proxy proxies (e.g. found by the scanner), which
		// are rare in the wild — so /proxy/https is legitimately sparse. See
		// checker/https_smoke_test.go for the proof.
		// socks5 (typed via getProxyType on the URL)
		"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt",
		"https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
		"https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
		"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
		// socks4
		"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks4.txt",
		"https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt",
		"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
	}
)

// testableTypes are the proxy types the checker validates and the relay can egress
// through. http/https/socks5 are proxied via http.Transport.Proxy; socks4 (which net/http
// cannot proxy) is validated by dialing the test target THROUGH it with the socks package.
var testableTypes = []string{"http", "https", "socks5", "socks4"}

type proxyJob struct {
	addr    string
	typ     string
	due     time.Time
	recheck bool // a proxy already in the DB being re-validated (prune it if it now fails)
}

type checkResult struct {
	suspended bool
	job       proxyJob
	rt        float64
	anon      string
	ok        bool
	// quarantine, when non-empty, is the reason a proxy must be PERMANENTLY quarantined
	// (honeypot: plaintext tamper/substitution only) — a definitive verdict, never an outage. The cycle
	// consumer records it in the DB, which shadows it at read time (no deletion); such a
	// result is never "suspended".
	quarantine string
}

// pruneThreshold is how many CONSECUTIVE failed rechecks a stored proxy must accumulate
// before it's deleted. Free proxies flap, so pruning on a single failure evicts working
// ones and inflates re-harvest churn; a small grace keeps intermittent proxies alive.
const pruneThreshold = 3

// CheckManager orchestrates proxy harvesting, validation, persistence and serving.
type CheckManager struct {
	owned         *checkservice.Client // Configured before starting workers; shared with rechecks.
	cfg           *config.Config
	db            *db.DB
	cache         map[string][]string
	mu            sync.RWMutex
	directClient  *http.Client
	gate          *validationGate
	scheduling    *schedulerStats
	skipHarvest   bool
	skipRechecks  bool
	harvestOffset int

	// recheckFails counts consecutive failed rechecks per "typ|addr" (touched only by the
	// single RunCycle goroutine). A proxy is pruned once it reaches pruneThreshold; any
	// success resets it.
	recheckFails map[string]int

	// Adaptive recheck state (single-RunCycle-goroutine access): streak counts consecutive
	// successes per "typ|addr"; nextRecheck holds when a stored proxy is next due for
	// re-validation. Stable proxies get longer intervals, so they aren't rechecked every
	// cycle. Both are cleared on a failure (recheck next cycle).
	streak      map[string]int
	nextRecheck map[string]time.Time

	// Endpoints used for validation, each a failover list tried in order. Default to the
	// public IP-echo / proxy-list URLs; overridable (e.g. self-hosted echoes, or to point
	// tests at local fakes).
	IPURLs   []string // self-IP echoes (fetched directly)
	TestURLs []string // proxy-test targets (fetched THROUGH each candidate)
	ListURLs []string // public proxy-list sources

	// GeoResolved, if set (wired from the geo enricher in main), returns the lifetime count of
	// geolocated proxy IPs. The checker folds the per-cycle delta into its single cycle-done
	// log line so the enricher needs no separate log stream. Read only by the RunCycle goroutine.
	GeoResolved     func() int64
	lastGeoResolved int64
}

// New creates a new CheckManager with the given config and database.
func New(cfg *config.Config, database *db.DB) *CheckManager {
	if cfg == nil {
		cfg = &config.Config{}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &CheckManager{
		cfg:          cfg,
		scheduling:   &schedulerStats{},
		gate:         newValidationGate(cfg.Workers),
		db:           database,
		cache:        make(map[string][]string),
		directClient: &http.Client{Timeout: timeout},
		recheckFails: make(map[string]int),
		streak:       make(map[string]int),
		nextRecheck:  make(map[string]time.Time),
		IPURLs:       publicIPURLs,
		TestURLs:     proxyTestURLs,
		ListURLs:     publicProxyURLs,
	}
}

// Start runs the validation loop until ctx is cancelled: each cycle re-fetches the
// self-IP, gathers candidates (public lists + the scanner's _scan_results + a recheck
// of stored proxies), validates them through a bounded worker pool, PERSISTS survivors
// to the per-type DB tables, prunes proxies that no longer work, consumes the scan
// results, and refreshes the in-memory cache. A cancelled ctx returns nil (graceful).
func (cm *CheckManager) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if cm.cfg == nil {
		return fmt.Errorf("config is required")
	}
	ctx, cancel := context.WithCancel(ctx)
	done := cm.startRechecks(ctx)
	defer func() { cancel(); <-done }()
	interval := cm.cfg.CheckInterval
	if interval <= 0 {
		interval = 60 * time.Second
	}
	for {
		cm.RunCycle(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// RunCycle performs one harvest→validate→persist→prune pass. Errors are logged-by-skip
// (a transient self-IP/DB failure skips this cycle rather than killing the service).
func (cm *CheckManager) RunCycle(ctx context.Context) {
	start := time.Now()
	// Re-fetch the self-IP every cycle: without it we cannot tell a working proxy from
	// one that echoes our own IP, so a failed fetch must SKIP the cycle (not validate),
	// and a later cycle recovers — fixing the permanent-degrade-on-startup failure mode.
	sip, err := cm.fetchPublicIP(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if cm.owned != nil {
			log.Printf("checker: owned check service unavailable (%v) — SKIPPING cycle; no public fallback or proxy failure updates", err)
			return
		}
		// This is the silent-stall failure mode: without a self-IP NOTHING gets validated,
		// so make it loud — the operator needs to know the pipeline is blocked on network.
		log.Printf("checker: self-IP fetch FAILED from all %d endpoints (%v) — SKIPPING cycle; no proxies will be validated until this recovers (check network egress)", len(cm.IPURLs), err)
		return
	}

	jobs, scanIPs := cm.gatherCandidates(ctx)
	if len(jobs) == 0 {
		log.Printf("checker: cycle start (self-IP %s): 0 candidates — public lists unreachable and DB empty; nothing to validate", sip)
		cm.deleteScanResults(scanIPs)
		return
	}

	var fresh, recheck int
	for _, j := range jobs {
		if j.recheck {
			recheck++
		} else {
			fresh++
		}
	}
	log.Printf("checker: cycle start (self-IP %s): validating %d candidates (%d from lists/scan, %d re-checks) with %d workers", sip, len(jobs), fresh, recheck, cm.cfg.Workers)

	stored := map[string]int{}
	var okCount, prunedCount, quarantinedCount, processed int
	cycleSuspended := false
	var prune = map[string][]string{}
	// Persist each survivor AS IT PASSES (not at end of cycle), so the API/relay see fresh
	// proxies within seconds of startup instead of after the whole multi-minute sweep.
	for r := range cm.validateStream(ctx, sip, jobs) {
		processed++
		key := r.job.typ + "|" + r.job.addr
		// An endpoint outage is not an upstream failure.
		if r.suspended {
			cycleSuspended = true
			continue
		}
		// Permanent quarantine (honeypot: plaintext tamper/substitution only): record it (read-time shadowed, never
		// deleted) and drop any adaptive/failure state. It is never served, re-tested or
		// re-added (forever).
		if r.quarantine != "" {
			quarantinedCount++
			delete(cm.recheckFails, key)
			delete(cm.streak, key)
			delete(cm.nextRecheck, key)
			if cm.db != nil {
				if err := cm.db.Quarantine(r.job.typ, r.job.addr, r.quarantine); err != nil {
					log.Printf("checker: quarantine %s %s: %v", r.job.typ, r.job.addr, err)
				} else {
					log.Printf("checker: QUARANTINED %s %s — %s", r.job.typ, r.job.addr, r.quarantine)
				}
			}
			continue
		}
		if r.ok {
			okCount++
			stored[r.job.typ]++
			delete(cm.recheckFails, key) // success resets the failure streak
			// Adaptive recheck: grow the streak and push the next-due time out.
			cm.streak[key]++
			cm.nextRecheck[key] = time.Now().Add(cm.recheckInterval(cm.streak[key]))
			if cm.db != nil {
				// last_checked at the moment of storing (not cycle start): in a long cycle
				// a cycle-start timestamp would already be stale and get filtered by the
				// API's default age window.
				now := time.Now().UTC().Format("2006-01-02 15:04:05")
				if err := cm.db.StoreProxyTier(r.job.typ, r.job.addr, round2(r.rt), now, r.anon); err != nil {
					log.Printf("checker: store %s %s: %v", r.job.typ, r.job.addr, err)
				}
			}
			// Push newly-stored proxies into the relay cache mid-cycle (silently).
			if okCount%25 == 0 {
				cm.refreshCacheFromDB()
			}
		} else if r.job.recheck && cm.db != nil {
			// A failure resets adaptive state so the proxy is rechecked promptly next cycle.
			delete(cm.streak, key)
			delete(cm.nextRecheck, key)
			// Grace: only prune after pruneThreshold CONSECUTIVE failed rechecks, so a
			// momentarily-flaky proxy isn't evicted (and re-harvested) on one bad cycle.
			cm.recheckFails[key]++
			if cm.recheckFails[key] >= pruneThreshold {
				prune[r.job.typ] = append(prune[r.job.typ], r.job.addr)
				delete(cm.recheckFails, key)
				prunedCount++
			}
		}
	}
	for typ, dead := range prune {
		_ = cm.db.DeleteProxies(typ, dead)
	}
	// Evict adaptive-recheck state for proxies long gone from the DB (retention/prune) so the
	// maps don't accumulate dead keys. A live proxy's nextRecheck is at most
	// MaxRecheckInterval in the future; anything hours in the past is abandoned.
	staleCutoff := time.Now().Add(-24 * time.Hour)
	for k, due := range cm.nextRecheck {
		if due.Before(staleCutoff) {
			delete(cm.nextRecheck, k)
			delete(cm.streak, k)
		}
	}
	// recheckFails can't age out via nextRecheck (a failure deletes the proxy's nextRecheck
	// entry), so evict it separately: a stored proxy still failing rechecks is re-queued every
	// cycle (its nextRecheck was cleared, so it's always "due"), so any recheckFails key NOT in
	// this cycle's job set belongs to a proxy that has left the DB — drop it. Without this the
	// map strands keys for proxies pruned while stuck at 1–2 fails (below pruneThreshold).
	if len(cm.recheckFails) > 0 {
		present := make(map[string]struct{}, len(jobs))
		for _, j := range jobs {
			present[j.typ+"|"+j.addr] = struct{}{}
		}
		for k := range cm.recheckFails {
			if _, ok := present[k]; !ok {
				delete(cm.recheckFails, k)
			}
		}
	}
	// The scanner's candidates have now been classified/validated, so consume them
	// (mirrors checker.py -scan clearing _scan_results) regardless of outcome.
	if !cycleSuspended && (cm.owned == nil || ctx.Err() == nil) {
		cm.deleteScanResults(scanIPs)
	}

	// Retention: drop proxies not successfully re-validated within MaxProxyAge, bounding
	// table growth (and next cycle's recheck job count) over long uptime.
	if cm.db != nil && cm.cfg.MaxProxyAge > 0 && !cycleSuspended && (cm.owned == nil || ctx.Err() == nil) {
		cutoff := time.Now().UTC().Add(-cm.cfg.MaxProxyAge).Format("2006-01-02 15:04:05")
		if n, err := cm.db.PruneStale(cutoff); err != nil {
			log.Printf("checker: retention prune failed: %v", err)
		} else if n > 0 {
			log.Printf("checker: retention pruned %d proxies older than %s", n, cm.cfg.MaxProxyAge)
		}
	}
	// Keep the geo table bounded to the live pool: drop enrichment rows for proxy IPs that
	// have since left the DB. Without this _geo is insert-only and grows forever (and bloats
	// the enricher's per-cycle full-table scan). Gated on GeoLookup so it's a no-op when the
	// enricher isn't populating _geo at all.
	if cm.db != nil && cm.cfg.GeoLookup {
		if n, err := cm.db.PruneGeoOrphans(); err != nil {
			log.Printf("checker: geo prune failed: %v", err)
		} else if n > 0 {
			log.Printf("checker: pruned %d orphaned geo rows", n)
		}
	}
	// Keep the discovery-attribution count in sync with the live pool: drop rows for proxies
	// that have since been pruned as dead, so "via discover" reflects the currently-live
	// contribution (≤ total) rather than a lifetime tally that only ever grows.
	if cm.db != nil {
		if _, err := cm.db.PruneDiscoveredOrphans(); err != nil {
			log.Printf("checker: discovered prune failed: %v", err)
		}
	}

	cm.refreshCacheFromDB()
	// Fold geo enrichment progress into this one line (the enricher stays silent): show how
	// many proxy IPs it geolocated during this cycle and the running total.
	geoNote := ""
	if cm.GeoResolved != nil {
		cur := cm.GeoResolved()
		geoNote = fmt.Sprintf(", geo +%d (%d total)", cur-cm.lastGeoResolved, cur)
		cm.lastGeoResolved = cur
	}
	quarNote := ""
	if quarantinedCount > 0 {
		quarNote = fmt.Sprintf(", %d quarantined (honeypot)", quarantinedCount)
	}
	log.Printf("checker: cycle done in %s: %d/%d validated OK (http=%d https=%d socks4=%d socks5=%d), %d pruned dead%s%s",
		time.Since(start).Round(time.Second), okCount, len(jobs),
		stored["http"], stored["https"], stored["socks4"], stored["socks5"], prunedCount, quarNote, geoNote)
}

// gatherCandidates builds the dedup'd job set for a cycle and the list of scan-result
// ip:ports consumed (to delete afterwards). Sources: public lists (typed), the
// scanner's _scan_results (untyped → tried as each testable type), and stored proxies
// (recheck). A nil/absent DB simply yields fewer sources.
func (cm *CheckManager) gatherCandidates(ctx context.Context) (jobs []proxyJob, scanIPs []string) {
	seen := map[proxyJob]int{}
	newCount := 0
	// Permanently-quarantined proxies are never re-tested. Rechecks come from
	// GetProxiesByType (which already excludes them), but fresh candidates from scan results
	// and public lists are filtered here. Loaded once per cycle.
	quarantined := map[string]struct{}{}
	if cm.db != nil {
		if rows, err := cm.db.QuarantinedList(); err == nil {
			for _, q := range rows {
				quarantined[q.Typ+"|"+q.Proxy] = struct{}{}
			}
		}
	}
	isQuar := func(addr, typ string) bool {
		_, bad := quarantined[typ+"|"+strings.TrimSpace(addr)]
		return bad
	}
	add := func(addr, typ string, recheck bool) bool {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return false
		}
		key := proxyJob{addr: addr, typ: typ}
		if i, ok := seen[key]; ok {
			if recheck {
				jobs[i].recheck = true
			}
			return true
		}
		if !recheck && cm.cfg.MaxCandidates > 0 && newCount >= cm.cfg.MaxCandidates {
			return false
		}
		if !recheck {
			newCount++
		}
		seen[key] = len(jobs)
		jobs = append(jobs, proxyJob{addr: addr, typ: typ, recheck: recheck})
		return true
	}
	if cm.db != nil {
		// Scans precede bulk lists so a full public-list allowance cannot discard or
		// indefinitely defer scanner results. Consume only fully admitted addresses.
		if !cm.skipHarvest {
			allScan, _ := cm.db.GetScanResults()
			for _, ipPort := range allScan {
				complete := true
				for _, typ := range testableTypes {
					// A quarantined (ip,type) is permanently handled — skip it without
					// blocking consumption of the untyped scan result for the other types.
					if isQuar(ipPort, typ) {
						continue
					}
					if !add(ipPort, typ, false) {
						complete = false
					}
				}
				if complete {
					scanIPs = append(scanIPs, ipPort)
				}
			}
		}
		if !cm.skipRechecks {
			now := time.Now()
			for _, typ := range testableTypes {
				stored, _ := cm.db.GetProxiesByType(typ)
				for _, p := range stored {
					due := cm.nextRecheck[typ+"|"+p]
					if cm.cfg.MaxRecheckInterval > 0 && !due.IsZero() && now.Before(due) {
						continue
					}
					add(p, typ, true)
					if due.IsZero() {
						due = now
					}
					jobs[seen[proxyJob{addr: p, typ: typ}]].due = due
				}
			}
		}
	}
	if !cm.skipHarvest {
		lists := cm.fetchPublicProxies(ctx)
		var total int
		for _, typ := range testableTypes {
			sort.Strings(lists[typ])
			total += len(lists[typ])
		}
		if total > 0 {
			offset := cm.harvestOffset % total
			visited := 0
			// Traverse the sorted typed lists circularly without another full candidate copy.
			for pass := 0; pass < 2; pass++ {
				at := 0
				for _, typ := range testableTypes {
					for _, p := range lists[typ] {
						idx := at
						at++
						if (pass == 0 && idx < offset) || (pass == 1 && idx >= offset) {
							continue
						}
						if cm.cfg.MaxCandidates > 0 && newCount >= cm.cfg.MaxCandidates {
							break
						}
						if isQuar(p, typ) {
							continue // never re-test a quarantined proxy
						}
						add(p, typ, false)
						visited++
					}
				}
			}
			cm.harvestOffset = (offset + visited) % total
		}
	}
	return jobs, scanIPs
}

// recheckInterval returns the adaptive cadence for a proxy with the given consecutive
// success streak: CheckInterval doubled per success, capped at MaxRecheckInterval.
func (cm *CheckManager) recheckInterval(streak int) time.Duration {
	base := cm.cfg.CheckInterval
	if base <= 0 {
		base = 60 * time.Second
	}
	max := cm.cfg.MaxRecheckInterval
	if max <= 0 {
		return base
	}
	d := base
	for i := 0; i < streak && d < max; i++ {
		d *= 2
	}
	if d > max {
		d = max
	}
	return d
}

// validateStream runs jobs through a bounded worker pool and STREAMS each result on the
// returned channel as it's checked (rather than collecting the whole batch first), so the
// caller can persist survivors in real time — with 100k+ candidates a batch-at-the-end
// approach leaves the DB empty for the entire (very long) cycle. The channel closes when
// every job has been checked (or ctx is cancelled).
func (cm *CheckManager) validateStream(ctx context.Context, sip string, jobs []proxyJob) <-chan checkResult {
	in := make(chan proxyJob)
	for _, job := range jobs {
		if job.recheck {
			cm.scheduling.pendingRechecks.Add(1)
		} else {
			cm.scheduling.pendingCandidates.Add(1)
		}
	}
	go func() {
		defer close(in)
		for i, job := range jobs {
			select {
			case in <- job:
				if job.recheck {
					cm.scheduling.pendingRechecks.Add(-1)
				} else {
					cm.scheduling.pendingCandidates.Add(-1)
				}
			case <-ctx.Done():
				for _, pending := range jobs[i:] {
					if pending.recheck {
						cm.scheduling.pendingRechecks.Add(-1)
					} else {
						cm.scheduling.pendingCandidates.Add(-1)
					}
				}
				return
			}
		}
	}()
	return cm.validateStreamChan(ctx, sip, len(jobs), in)
}

// validateStreamChan is validateStream's core over a job CHANNEL (fed continuously), so a
// producer — a cycle's slice, or the discovery scanner streaming open ports as it finds them —
// can pipe jobs in without materializing them first. workerHint caps the pool to the known job
// count when >0 (0 = unknown → use the full configured worker count).
func (cm *CheckManager) validateStreamChan(ctx context.Context, sip string, workerHint int, in <-chan proxyJob) <-chan checkResult {
	workers := cm.cfg.Workers
	if workers <= 0 {
		workers = 1
	}
	if workerHint > 0 && workers > workerHint {
		workers = workerHint
	}
	out := make(chan checkResult, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range in {
				var release func()
				if cm.gate != nil {
					var err error
					release, err = cm.gate.acquire(ctx, job.recheck)
					if err != nil {
						return
					}
				}
				if job.recheck && !job.due.IsZero() {
					lag := time.Since(job.due)
					if lag < 0 {
						lag = 0
					}
					cm.scheduling.lastRecheckLag.Store(int64(lag))
				}
				rt, anon, ok, quarantine := cm.check(ctx, sip, job)
				// A quarantine verdict (honeypot: tamper/substitution) is definitive — never excuse it
				// as an endpoint outage. Only an ordinary failure (no reason) may be suspended.
				suspended := false
				if !ok && quarantine == "" && cm.owned != nil {
					suspended = ctx.Err() != nil || !cm.owned.Healthy(ctx)
				}
				if release != nil {
					release()
				}
				select {
				case out <- checkResult{job: job, rt: rt, anon: anon, ok: ok, suspended: suspended, quarantine: quarantine}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(out)
	}()
	return out
}

// ValidateAndStoreStream validates each ip:port arriving on the channel as EVERY testable proxy
// type and stores survivors the moment they pass — continuously, until the channel closes. It
// reuses the exact per-proxy validation of a normal cycle (self-IP check, anonymity tiering,
// honeypot) but skips the cycle's recheck/prune bookkeeping, so it's a pure additive
// discovery path: found → validated (all types) → stored, with no wait for the next cycle.
// Returns the number of (proxy,type) rows stored. Safe to run alongside the background loop.
func (cm *CheckManager) ValidateAndStoreStream(ctx context.Context, ipPorts <-chan string) (int, []string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sip, err := cm.fetchPublicIP(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("self-IP fetch failed: %w", err)
	}

	// Fan each incoming ip:port out into one job per testable type.
	in := make(chan proxyJob)
	go func() {
		defer close(in)
		for hp := range ipPorts {
			hp = strings.TrimSpace(hp)
			if hp == "" {
				continue
			}
			for _, typ := range testableTypes {
				// Never re-test a permanently-quarantined proxy.
				if cm.db != nil {
					if q, _ := cm.db.IsQuarantined(typ, hp); q {
						continue
					}
				}
				select {
				case in <- proxyJob{addr: hp, typ: typ}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	var processed, stored int
	newSet := map[string]struct{}{} // distinct net-new proxy ADDRESSES (for adaptive expansion)
	var netNew []string
	lastLog := time.Now()
	for r := range cm.validateStreamChan(ctx, sip, 0, in) {
		processed++
		// Periodic progress so a long streaming pass isn't a silent black box.
		if time.Since(lastLog) >= 30*time.Second {
			log.Printf("discover: validated %d candidates, stored %d (%d net-new) so far", processed, stored, len(netNew))
			lastLog = time.Now()
		}
		// A honeypot (tamper/substitution) verdict permanently quarantines the proxy (shadowed at read
		// time — never served or re-checked again; the row is not deleted).
		if r.quarantine != "" {
			if cm.db != nil {
				if err := cm.db.Quarantine(r.job.typ, r.job.addr, r.quarantine); err != nil {
					log.Printf("discover: quarantine %s %s: %v", r.job.typ, r.job.addr, err)
				} else {
					log.Printf("discover: QUARANTINED %s %s — %s", r.job.typ, r.job.addr, r.quarantine)
				}
			}
			continue
		}
		if !r.ok || cm.db == nil {
			continue
		}
		// Attribution: a survivor not already in its type table is a NET-NEW proxy that
		// discovery contributed — record it so the dashboard can show discovery's unique yield.
		exists, _ := cm.db.ProxyExists(r.job.typ, r.job.addr)
		now := time.Now().UTC().Format("2006-01-02 15:04:05")
		if err := cm.db.StoreProxyTier(r.job.typ, r.job.addr, round2(r.rt), now, r.anon); err != nil {
			log.Printf("discover: store %s %s: %v", r.job.typ, r.job.addr, err)
			continue
		}
		stored++
		if !exists { // wasn't in the pool before → net-new proxy from discovery
			_ = cm.db.RecordDiscovered(r.job.typ, r.job.addr, now)
			if _, seen := newSet[r.job.addr]; !seen {
				newSet[r.job.addr] = struct{}{}
				netNew = append(netNew, r.job.addr)
			}
		}
		if stored%25 == 0 {
			cm.refreshCacheFromDB() // push fresh survivors to the relay mid-stream
		}
	}
	cm.refreshCacheFromDB()
	log.Printf("discover: validated %d candidates, stored %d proxies (%d net-new)", processed, stored, len(netNew))
	return stored, netNew, nil
}

// setHeaders applies the browser-like User-Agent (+ a permissive Accept) that gets requests
// past anti-bot gateways which reject the default Go user-agent.
func setHeaders(req *http.Request) {
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
}

// ipResult is a parsed IP-echo response: the origin the target saw (possibly a comma-joined
// X-Forwarded-For chain) and, for header-reflecting endpoints (httpbin /get), the request
// headers the target received — which drive anonymity classification.
type ipResult struct {
	origin     string
	headers    map[string]string
	hasHeaders bool
}

// parseIPResult extracts origin (+ headers, when present) from an IP-echo body: JSON
// ({"origin"/"ip":…, "headers":{…}} httpbin) or a bare plaintext IP (icanhazip/ipify text).
func parseIPResult(body []byte) ipResult {
	t := strings.TrimSpace(string(body))
	if strings.HasPrefix(t, "{") {
		var r struct {
			Origin  string            `json:"origin"`
			IP      string            `json:"ip"`
			Headers map[string]string `json:"headers"`
		}
		if json.Unmarshal([]byte(t), &r) != nil {
			return ipResult{}
		}
		origin := r.Origin
		if origin == "" {
			origin = r.IP
		}
		return ipResult{origin: origin, headers: r.Headers, hasHeaders: r.Headers != nil}
	}
	return ipResult{origin: t}
}

// proxyRevealingHeaders are request headers whose presence (as seen by the target) reveals
// that the connection came through a proxy — the difference between an "anonymous" and an
// "elite" (high-anon) proxy.
var proxyRevealingHeaders = map[string]struct{}{
	"via": {}, "x-forwarded-for": {}, "x-forwarded": {}, "forwarded": {},
	"x-real-ip": {}, "client-ip": {}, "x-client-ip": {}, "x-proxy-id": {},
	"proxy-connection": {}, "x-forwarded-host": {}, "x-forwarded-proto": {},
}

// classifyAnon decides a proxy's anonymity from what the target saw. leaked=true means our
// real IP appeared (origin chain or a header) → transparent → the proxy must be REJECTED.
// Otherwise the tier is "elite" (no proxy-revealing headers) or "anonymous" (some present),
// or "" when the endpoint didn't reflect headers (unknown, but still anonymous by origin).
func classifyAnon(sip string, res ipResult) (tier string, leaked bool) {
	for _, o := range strings.Split(res.origin, ",") {
		if strings.TrimSpace(o) == sip {
			leaked = true
		}
	}
	if !res.hasHeaders {
		return "", leaked
	}
	revealing := false
	for name, val := range res.headers {
		if _, ok := proxyRevealingHeaders[strings.ToLower(strings.TrimSpace(name))]; ok {
			revealing = true
		}
		if strings.Contains(val, sip) {
			leaked = true
		}
	}
	if leaked {
		return "transparent", true
	}
	if revealing {
		return "anonymous", false
	}
	return "elite", false
}

// check validates one proxy by requesting a test URL through it and confirming the returned
// origin is NOT our own IP (i.e. the proxy actually relays + masks). Returns the measured
// response time (seconds) and whether it passed. It tries the test endpoints in order,
// failing over on an endpoint-level error (e.g. 503) but treating a TRANSPORT error as a
// dead proxy (no point trying other endpoints through it). Closes idle connections so a
// full sweep doesn't leak a transport/fd per proxy.
//
// The final return value is a QUARANTINE REASON, and ONLY genuine tamper/substitution earns
// it: when non-empty the proxy returned a plaintext body that is not a validly-signed fresh
// Observation (honeypot/echo/forgery) and must be permanently excluded. A transparent proxy
// that LEAKS our egress IP but relays faithfully is NOT a honeypot — it is a plain reject
// (empty reason, ok=false), re-check eligible like any ordinary (prune-eligible, possibly
// transient) failure.
func (cm *CheckManager) check(ctx context.Context, sip string, job proxyJob) (float64, string, bool, string) {
	if sip == "" {
		return 0, "", false, ""
	}
	if cm.owned != nil {
		start := time.Now()
		// HTTPS leg: proves the proxy relays TLS (and, with deep, POST+WebSocket) faithfully.
		// A substituting honeypot passes this — it relays 443 — so it is liveness, not integrity.
		o, err := cm.owned.Probe(ctx, job.typ+"://"+job.addr, cm.cfg.ConnectTimeout, cm.cfg.CheckServiceDeep)
		httpsOK := err == nil
		if err != nil && !cm.owned.HoneypotGate() {
			return 0, "", false, "" // dead/unreachable proxy — ordinary failure, no quarantine
		}
		if cm.owned.HoneypotGate() {
			// Signed PLAINTEXT integrity leg: the correct answer is an Ed25519 signature over
			// our fresh nonce, which a content-substituting exit cannot forge. It is authoritative
			// for BOTH honeypot and anonymity, because only over plaintext can a forwarding proxy
			// add Via/X-Forwarded-For headers (the encrypted CONNECT leg cannot reveal them).
			//
			// Run it even when the HTTPS liveness leg did NOT pass: crude echo-honeypots (the
			// Tor-exit $_SERVER-echo class) often cannot relay TLS at all, so the HTTPS leg fails,
			// yet they still echo plaintext. We must positively catch that as tamper rather than
			// let it hide as "inconclusive". The plaintext leg runs at most once per proxy.
			op, perr := cm.owned.ProbePlaintext(ctx, job.typ+"://"+job.addr, cm.cfg.ConnectTimeout)
			if perr != nil {
				if errors.Is(perr, checkservice.ErrTampered) {
					// Positive honeypot verdict (substituted/echoed plaintext body) → permanent
					// quarantine, whether or not the HTTPS liveness leg passed.
					return 0, "", false, "honeypot: plaintext response not validly signed (" + perr.Error() + ")"
				}
				// Integrity could not be POSITIVELY confirmed (the proxy could not carry
				// plaintext to our service). Do not serve — but not a honeypot, so no quarantine.
				return 0, "", false, ""
			}
			tier, leaked := classifyAnon(sip, ipResult{origin: op.Origin, headers: op.Headers, hasHeaders: true})
			if leaked {
				// Transparent proxy leaking our egress IP (Origin or a revealing header). This is
				// a low-anonymity verdict, NOT tampering — the proxy relayed our signed plaintext
				// faithfully. Per operator policy it is a plain REJECT (ok=false, no quarantine):
				// never served this cycle, but re-check eligible like any ordinary failure. Only
				// genuine tamper/substitution (ErrTampered above) earns permanent quarantine.
				log.Printf("checker: rejected %s %s (transparent/leaking egress IP), re-check eligible", job.typ, job.addr)
				return 0, "", false, ""
			}
			if !httpsOK {
				// Faithful signed plaintext, but the HTTPS liveness leg did not pass: the proxy is
				// honest (not a honeypot) yet not usable over TLS. Serving policy is unchanged —
				// it still requires the HTTPS leg — so this is inconclusive/not served, re-check
				// eligible. Never quarantine (it proved faithful).
				return 0, "", false, ""
			}
			return time.Since(start).Seconds(), tier, true, ""
		}
		// No plaintext gate configured: preserve the prior HTTPS-only behaviour exactly. An
		// encrypted visitor path cannot reveal a forwarding proxy's plaintext headers, so tier
		// stays "unknown"; a leak (our egress seen as the origin) is rejected but not quarantined.
		_, leaked := classifyAnon(sip, ipResult{origin: o.Origin, headers: o.Headers, hasHeaders: true})
		return time.Since(start).Seconds(), "", !leaked, ""
	}
	timeout := cm.cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	// A short connect timeout fails dead proxies fast (so a sweep converges) while the
	// overall client Timeout still gives a slow-but-alive proxy time to answer.
	connectTimeout := cm.cfg.ConnectTimeout
	if connectTimeout <= 0 || connectTimeout > timeout {
		connectTimeout = timeout
	}
	dialer := &net.Dialer{Timeout: connectTimeout}
	var transport *http.Transport
	if job.typ == "socks4" {
		// net/http can't proxy socks4, so dial the test target THROUGH the socks4 proxy and
		// let the transport run TLS/HTTP over that tunnel (socks4a resolves the hostname).
		addr := job.addr
		transport = &http.Transport{
			DialContext: func(ctx context.Context, _, target string) (net.Conn, error) {
				dctx, cancel := context.WithTimeout(ctx, connectTimeout)
				defer cancel()
				return socks.Dial4(dctx, addr, target)
			},
		}
	} else {
		proxyURL, err := url.Parse(job.typ + "://" + job.addr)
		if err != nil {
			return 0, "", false, ""
		}
		transport = &http.Transport{Proxy: http.ProxyURL(proxyURL), DialContext: dialer.DialContext}
		if job.typ == "https" {
			// An https proxy's own hop is TLS. Free https proxies almost universally present
			// self-signed/mismatched certs, so verifying that hop would reject them ALL (why
			// the https pool was always empty). Skip verification here — matches the relay,
			// which dials https upstreams the same way. (The test URL is a throwaway IP echo.)
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		}
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout}

	for _, testURL := range cm.TestURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
		if err != nil {
			continue
		}
		setHeaders(req)
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			// Transport error → the PROXY failed (unreachable/refused/timeout), not the
			// endpoint; other endpoints won't fare better through a dead proxy.
			return 0, "", false, ""
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		rt := time.Since(start).Seconds()
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue // endpoint problem (e.g. 503) — try the next test URL through this proxy
		}
		res := parseIPResult(body)
		if res.origin == "" {
			continue
		}
		// Classify anonymity. A leak (our IP in the origin chain OR any reflected header)
		// means transparent → reject; otherwise keep, tagged elite/anonymous (or "" when the
		// endpoint didn't reflect headers).
		tier, leaked := classifyAnon(sip, res)
		if leaked {
			return 0, "", false, ""
		}
		// Honeypot/tamper check: reject proxies that rewrite plaintext HTTP responses. Without
		// the owned signed service we have no unforgeable proof, so tampering here is only a
		// reject (reason ""), never a permanent quarantine. all-canaries-unreachable reports
		// confirmed=false (integrity NOT positively confirmed); to avoid breaking the public
		// default we still admit it (clean=true) rather than fail every proxy that can't reach
		// the external canaries — the signed owned path is where "unconfirmed ⇒ not served".
		if cm.cfg.HoneypotCheck {
			if clean, _ := honeypotClean(ctx, client, honeypotCanaries); !clean {
				return 0, "", false, ""
			}
		}
		return rt, tier, true, ""
	}
	return 0, "", false, ""
}

// honeypotClean fetches plaintext canaries through the proxy client (in order) and reports
// (clean, confirmed). It is FALSE-POSITIVE-SAFE: transport errors / non-200 (the endpoint being
// unreachable through this proxy) fall through to the next canary; only a clean 200 whose body
// fails the canary's check (e.g. HTML where an IP was expected) is treated as tampering
// (clean=false, confirmed=true). If NO canary responds, integrity could not be POSITIVELY
// confirmed → (clean=true, confirmed=false): "unknown/not-confirmed", not silently proven clean.
func honeypotClean(ctx context.Context, client *http.Client, canaries []canary) (clean bool, confirmed bool) {
	for _, c := range canaries {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
		if err != nil {
			continue
		}
		setHeaders(req)
		resp, err := client.Do(req)
		if err != nil {
			continue // unreachable through this proxy — try the next canary
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		return c.ok(string(body)), true // first responsive canary decides (confirmed)
	}
	return true, false // nothing responded — unknown/not-confirmed
}

// refreshCacheFromDB rebuilds the in-memory cache (read by the relay selector and the
// API) from the authoritative DB state after a cycle.
func (cm *CheckManager) refreshCacheFromDB() {
	if cm.db == nil {
		return
	}
	next := make(map[string][]string)
	for _, typ := range testableTypes {
		if list, err := cm.db.GetProxiesByType(typ); err == nil && len(list) > 0 {
			next[typ] = list
		}
	}
	cm.mu.Lock()
	cm.cache = next
	cm.mu.Unlock()
}

func (cm *CheckManager) deleteScanResults(scanIPs []string) {
	if cm.db != nil && len(scanIPs) > 0 {
		_ = cm.db.DeleteScanResults(scanIPs)
	}
}

func round2(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }

// fetchPublicIP returns our own public IP, trying each configured endpoint in order until
// one succeeds (so a single provider outage/503 doesn't stall the whole pipeline).
func (cm *CheckManager) fetchPublicIP(ctx context.Context) (string, error) {
	if cm.owned != nil {
		o, err := cm.owned.Probe(ctx, "", 0, false)
		return o.Origin, err
	}
	var lastErr error
	for _, u := range cm.IPURLs {
		ip, err := cm.fetchSelfIP(ctx, u)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", u, err)
			continue
		}
		return ip, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no self-IP endpoints configured")
	}
	return "", lastErr
}

func (cm *CheckManager) fetchSelfIP(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	setHeaders(req)
	resp, err := cm.directClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("bad status: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return "", err
	}
	// Directly (not through a proxy) the origin is just our IP; take the first component
	// and validate it parses as an IP.
	first := strings.TrimSpace(strings.Split(parseIPResult(body).origin, ",")[0])
	if net.ParseIP(first) == nil {
		return "", fmt.Errorf("unparseable IP %q", first)
	}
	return first, nil
}

func (cm *CheckManager) fetchPublicProxies(ctx context.Context) map[string][]string {
	proxies := make(map[string][]string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var failed int
	dedupe := &sync.Map{}
	for _, u := range cm.ListURLs {
		wg.Add(1)
		go func(urlStr string) {
			defer wg.Done()
			typ := getProxyType(urlStr)
			list, err := cm.fetchProxyList(ctx, urlStr)
			if err != nil {
				// Don't spam every URL, but surface that a source failed so a fully-blocked
				// egress (every list failing) is visible rather than a silent empty harvest.
				mu.Lock()
				failed++
				mu.Unlock()
				log.Printf("checker: proxy list fetch failed: %s (%v)", urlStr, err)
				return
			}
			for _, p := range list {
				if _, loaded := dedupe.LoadOrStore(typ+"|"+p, true); loaded {
					continue
				}
				mu.Lock()
				proxies[typ] = append(proxies[typ], p)
				mu.Unlock()
			}
		}(u)
	}
	wg.Wait()
	return proxies
}

func (cm *CheckManager) fetchProxyList(ctx context.Context, urlStr string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cm.directClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes))
	if err != nil {
		return nil, err
	}
	var proxies []string
	for _, line := range strings.Split(string(body), "\n") {
		if addr, ok := normalizeProxyLine(line); ok {
			proxies = append(proxies, addr)
		}
	}
	return proxies, nil
}

// normalizeProxyLine cleans one line from a public proxy list into a bare "host:port",
// returning ok=false for blanks, comments, and anything not shaped like host:port. It
// tolerates the formats seen across the configured sources: a leading scheme
// ("http://1.2.3.4:80" — proxifly) and trailing columns ("1.2.3.4:80 US",
// "1.2.3.4:80\t1200ms"). It also rejects junk a list may inject (e.g. an upstream's
// "error code: 502"), so a transient source hiccup can't poison the candidate set.
func normalizeProxyLine(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", false
	}
	// Keep only the first whitespace-delimited token (drop trailing country/latency cols).
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		line = line[:i]
	}
	// Strip a leading scheme:// (http/https/socks4/socks5/...).
	if i := strings.Index(line, "://"); i >= 0 {
		line = line[i+3:]
	}
	host, port, err := net.SplitHostPort(line)
	if err != nil || host == "" {
		return "", false
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", false
	}
	return line, true
}

func getProxyType(u string) string {
	lower := strings.ToLower(u)
	// Strip the URL's own scheme first so the "https://" prefix of EVERY source URL doesn't
	// false-match the https branch — the type is inferred from the path/filename.
	if i := strings.Index(lower, "://"); i >= 0 {
		lower = lower[i+3:]
	}
	switch {
	case strings.Contains(lower, "socks4"):
		return "socks4"
	case strings.Contains(lower, "socks5"):
		return "socks5"
	case strings.Contains(lower, "https"):
		return "https"
	default:
		return "http"
	}
}

// Cache returns a copy of the current in-memory proxy cache grouped by type.
func (cm *CheckManager) Cache() map[string][]string {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	copyCache := make(map[string][]string, len(cm.cache))
	for k, v := range cm.cache {
		copyCache[k] = append([]string(nil), v...)
	}
	return copyCache
}
