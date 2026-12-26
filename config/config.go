// Package config provides application configuration loaded from defaults,
// JSON/INI files, and command-line flags. Flags override file values,
// which override defaults.
package config

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds the application settings.
type Config struct {
	CheckViaXrok     bool   // Start an owned check service through the installed xrok client.
	CheckServiceURL  string // Signed descriptor of an already running owned service.
	CheckServiceCA   string // Optional CA bundle for the owned HTTPS endpoint.
	CheckServiceDeep bool   // Also require POST integrity and WebSocket checks.
	// CheckSignedHoneypot arms the signed PLAINTEXT integrity + anonymity gate on the owned
	// path: each candidate is additionally probed over plaintext HTTP through the proxy against
	// the owned Ed25519-signed service. A response that is not a validly-signed fresh
	// Observation = the proxy tampered with plaintext = honeypot (permanent quarantine). Only
	// takes effect when an owned service is configured (checkViaXrok or checkServiceURL). With
	// checkViaXrok the plaintext endpoint is published automatically via an xrok RAW-TCP
	// passthrough; with checkServiceURL pass the plaintext descriptor explicitly in
	// CheckServicePlainURL. Default true. Set false to fall back to HTTPS-only owned checks.
	CheckSignedHoneypot bool
	// CheckSignedHoneypotSet records whether CheckSignedHoneypot was EXPLICITLY provided (flag
	// or file). When the plaintext leg cannot be established, an explicit true fails setup
	// (never silently starve the pool); a default-on true falls back to HTTPS-only with a warning.
	CheckSignedHoneypotSet bool
	// CheckServicePlainURL is the plaintext (http://…#pubkey) descriptor of the owned signed
	// service, for the split checkServiceURL case (the raw-TCP endpoint printed by
	// `proxymachine check-service`). Ignored with checkViaXrok (derived automatically).
	CheckServicePlainURL string
	// CheckPlainPortRange is the inclusive public remote-port range the xrok RAW-TCP plaintext
	// passthrough may use (the xrok server restricts this; default 9000-9019).
	CheckPlainPortRange string
	XrokBinary          string
	XrokConfig          string
	// Direct public-listen check-service mode (used by the `check-service` subcommand only).
	// When BOTH ListenHTTPS and ListenHTTP are set, the service is served directly on those
	// listeners and xrok is NOT started — for hosting the owned signed service on a neutral box
	// so checked proxies relay to a generic public IP rather than through an xrok tunnel.
	ListenHTTPS    string // TLS listen address for the signed service, e.g. ":443".
	ListenHTTP     string // Plaintext HTTP listen address (the honeypot plaintext leg), e.g. ":80".
	AdvertiseHost  string // Host/IP placed in the printed descriptors (what proxies reach).
	TLSCert        string // Certificate file for the HTTPS listener (SAN should include AdvertiseHost).
	TLSKey         string // Private key file for the HTTPS listener.
	SigningKeyFile string // Ed25519 signing keypair file: generated+saved if absent, loaded if present.
	MaxCandidates  int    // Maximum new candidates admitted per harvest cycle; zero disables the cap.
	Workers        int
	Timeout        time.Duration
	// ConnectTimeout bounds just the TCP connect (+ SOCKS handshake) to a candidate proxy,
	// separately from Timeout (the whole per-proxy validation). A short connect timeout lets
	// dead proxies fail fast so a sweep converges, while a slow-but-alive proxy still gets
	// the full Timeout to answer.
	ConnectTimeout time.Duration
	DBPath         string

	// CheckInterval is the cadence of the background re-validation loop (re-check
	// stored proxies, validate fresh scan results / public lists, prune dead).
	CheckInterval time.Duration

	// MaxProxyAge drops stored proxies not successfully re-validated within this window,
	// bounding table growth (and per-cycle recheck cost) over long uptime. 0 disables.
	MaxProxyAge time.Duration

	// MaxRecheckInterval caps the adaptive per-proxy recheck cadence: a proxy's recheck
	// interval doubles with each consecutive success (from CheckInterval) up to this cap, so
	// stable proxies are re-validated far less often than flaky ones. Keep it under the API's
	// default age window so adaptively-rechecked proxies still show as fresh. 0 disables
	// (recheck everything every cycle).
	MaxRecheckInterval time.Duration

	// RelayAddr / APIAddr / SocksAddr are the listen addresses. Default to LOOPBACK so a
	// fresh install is not an open proxy / open API exposed to the network. SocksAddr is
	// the client-facing SOCKS5 listener (empty → disabled).
	RelayAddr string
	APIAddr   string
	SocksAddr string

	// MaxFailover caps how many upstream proxies a single relayed request/tunnel will try
	// before giving up (bounds the round-robin walk over a DB full of dead proxies).
	MaxFailover int

	// ChainLength routes each CONNECT/SOCKS tunnel through this many proxies in sequence
	// (nested handshakes) for extra anonymity. 1 (default) = single hop. Higher = slower and
	// more fragile (all hops must be alive), so keep it small.
	ChainLength int

	// StickyHeader, when set, enables session affinity: relay requests carrying this header
	// are pinned to the upstream they last succeeded through (empty → sticky disabled).
	// StickyTTL is the sliding idle lifetime of a pin.
	StickyHeader string
	StickyTTL    time.Duration
	// SelectionPolicy is rotate (default) or stable (prefer a healthy destination pin).
	SelectionPolicy string
	UDPMode         string // direct (legacy behavior) or off; public TCP proxies do not carry UDP.

	// Sources, when non-empty, REPLACES the built-in public proxy-list URLs the checker
	// harvests from. Each source's type is inferred from its URL (http/socks4/socks5).
	Sources []string

	// HoneypotCheck, when true, runs a plaintext content canary through each proxy that
	// otherwise validated, rejecting proxies that TAMPER with the response body (ad/script
	// injection). TLS-MITM proxies are already rejected by strict target-cert verification.
	HoneypotCheck bool

	// GeoLookup, when true, runs a background process that enriches stored proxy IPs with
	// country/ASN/ISP via an online lookup (ip-api.com), independent of the checker.
	GeoLookup bool

	// Discover, when true, runs a background job that expands the proxy pool by port-scanning
	// the /24 neighbors of already-known proxies (on their recurring ports) through the
	// validated pool, feeding open ip:ports to the checker. Off by default (extra outbound scan
	// traffic). DiscoverInterval is the cadence; DiscoverMinDensity is the minimum known
	// proxies in a /24 for it to be treated as a provider block worth scanning.
	Discover           bool
	DiscoverInterval   time.Duration
	DiscoverMinDensity int

	// Discovery candidate strategies (validate-only, high-yield, no port scan): each pass
	// expands a shuffled sample of DiscoverExpandSample known proxies into sequential-IP
	// neighbors (same port, ip ± DiscoverSeqSpan) and common-port variants, then validates them.
	// DiscoverScan additionally runs the expensive /24 neighbor port-scan (low yield; off by default).
	DiscoverExpandSample int
	DiscoverSeqSpan      int
	DiscoverPortWindow   int
	DiscoverScan         bool

	// DiscoverAdaptiveRounds: after the initial expansion, run up to this many follow-up rounds
	// that WIDEN the search around each freshly-found proxy (whole port/IP block), stopping early
	// when a round finds nothing new. 0 disables adaptive expansion.
	DiscoverAdaptiveRounds int

	// DiscoverGapFill: sweep the full port range of the top DiscoverGapFillHosts port-farm hosts
	// to catch proxies in the gaps between clusters (which adaptive expansion can't bridge).
	DiscoverGapFill      bool
	DiscoverGapFillHosts int

	// ProxyUser / ProxyPass, when ProxyUser is non-empty, require HTTP Basic
	// Proxy-Authorization on every relay request. Empty → no auth (safe only with the
	// loopback default bind; a non-loopback RelayAddr should always set credentials).
	ProxyUser string
	ProxyPass string
}

// Load parses command-line flags and optional config file to produce Config.
// args should typically be os.Args[1:].
func Load(args []string) (*Config, error) {
	cfg := &Config{
		XrokBinary:             "xrok",
		CheckSignedHoneypot:    true,
		CheckPlainPortRange:    "9000-9019",
		Workers:                50,
		MaxCandidates:          10000,
		Timeout:                30 * time.Second,
		ConnectTimeout:         5 * time.Second,
		DBPath:                 "data.db",
		CheckInterval:          60 * time.Second,
		RelayAddr:              "127.0.0.1:3333",
		APIAddr:                "127.0.0.1:8000",
		SocksAddr:              "127.0.0.1:1080",
		MaxFailover:            5,
		ChainLength:            1,
		StickyTTL:              10 * time.Minute,
		SelectionPolicy:        "rotate",
		UDPMode:                "direct",
		MaxProxyAge:            24 * time.Hour,
		MaxRecheckInterval:     15 * time.Minute,
		HoneypotCheck:          true,
		GeoLookup:              true,
		DiscoverInterval:       30 * time.Minute,
		DiscoverMinDensity:     3,
		DiscoverExpandSample:   400,
		DiscoverSeqSpan:        4,
		DiscoverPortWindow:     6,
		DiscoverAdaptiveRounds: 2,
		DiscoverGapFill:        true,
		DiscoverGapFillHosts:   8,
	}

	var maxCandidates int
	var selectionPolicy, udpMode string
	var configPath string
	var workers, maxFailover, chainLength, discoverMinDensity, discoverExpandSample, discoverSeqSpan, discoverPortWindow, discoverAdaptiveRounds, discoverGapFillHosts int
	var timeout, checkInterval, stickyTTL, connectTimeout, maxProxyAge, maxRecheckInterval, discoverInterval time.Duration
	var dbPath, relayAddr, apiAddr, socksAddr, proxyUser, proxyPass, stickyHeader, sourcesArg, honeypotArg, geoArg, discoverArg, discoverScanArg, discoverGapFillArg string

	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	var ownedXrok, ownedDeep, ownedSignedHoneypot bool
	var ownedURL, ownedCA, xrokBin, xrokConfig string
	fs.BoolVar(&ownedXrok, "checkViaXrok", false, "Check through an owned service started with the installed configured xrok")
	fs.BoolVar(&ownedDeep, "checkServiceDeep", false, "Require owned-service POST integrity and WebSocket in addition to GET")
	fs.BoolVar(&ownedSignedHoneypot, "checkSignedHoneypot", true, "Arm the signed plaintext honeypot/anonymity gate on the owned path (quarantines plaintext-tampering exits); only active with an owned service")
	fs.StringVar(&ownedURL, "checkServiceURL", "", "Owned check-service descriptor (HTTPS URL with signing-key fragment)")
	var ownedPlainURL, plainPortRange string
	fs.StringVar(&ownedPlainURL, "checkServicePlainURL", "", "Plaintext (http) owned check-service descriptor for the split checkServiceURL case (raw-TCP endpoint; ignored with checkViaXrok)")
	fs.StringVar(&plainPortRange, "checkPlainPortRange", "", "Public remote-port range for the xrok raw-TCP plaintext passthrough (default 9000-9019)")
	var listenHTTPS, listenHTTP, advertiseHost, tlsCert, tlsKey, signingKeyFile string
	fs.StringVar(&listenHTTPS, "listenHTTPS", "", "check-service: serve the signed service over TLS at this address (e.g. :443); with -listenHTTP, skips xrok")
	fs.StringVar(&listenHTTP, "listenHTTP", "", "check-service: serve the SAME signed service over plaintext HTTP at this address (e.g. :80; the honeypot plaintext leg)")
	fs.StringVar(&advertiseHost, "advertiseHost", "", "check-service: host/IP placed in the printed descriptors (what proxies reach, e.g. 175.41.174.100)")
	fs.StringVar(&tlsCert, "tlsCert", "", "check-service: certificate file for the -listenHTTPS listener")
	fs.StringVar(&tlsKey, "tlsKey", "", "check-service: private key file for the -listenHTTPS listener")
	fs.StringVar(&signingKeyFile, "signingKeyFile", "", "check-service: Ed25519 signing-key file (generated+saved if absent, loaded if present) for stable descriptors across restarts")
	fs.StringVar(&ownedCA, "checkServiceCA", "", "Optional CA bundle for the owned HTTPS endpoint")
	fs.StringVar(&xrokBin, "xrokBinary", "xrok", "Installed xrok executable")
	fs.StringVar(&xrokConfig, "xrokConfig", "", "Existing xrok profile (default XROK_CONFIG or ~/.xrok/config.yaml)")
	fs.StringVar(&configPath, "config", "", "Path to JSON or INI config file")
	fs.IntVar(&maxCandidates, "maxCandidates", -1, "Maximum new candidates per harvest cycle (default 10000; 0 unlimited)")
	fs.IntVar(&workers, "workers", -1, "Number of workers")
	fs.DurationVar(&timeout, "timeout", -1, "Timeout duration")
	fs.DurationVar(&connectTimeout, "connectTimeout", -1, "Per-proxy connect timeout (default 5s)")
	fs.DurationVar(&checkInterval, "checkInterval", -1, "Background re-check interval")
	fs.DurationVar(&maxProxyAge, "maxProxyAge", -1, "Drop proxies not revalidated within this window (default 24h; 0 disables)")
	fs.DurationVar(&maxRecheckInterval, "maxRecheckInterval", -1, "Cap on adaptive per-proxy recheck cadence (default 15m; 0 = recheck every cycle)")
	fs.StringVar(&dbPath, "dbPath", "", "Path to database file")
	fs.StringVar(&relayAddr, "relayAddr", "", "HTTP relay listen address (default 127.0.0.1:3333)")
	fs.StringVar(&apiAddr, "apiAddr", "", "API listen address (default 127.0.0.1:8000)")
	fs.StringVar(&socksAddr, "socksAddr", "", "Client SOCKS5 listen address (default 127.0.0.1:1080; 'off' to disable)")
	fs.IntVar(&maxFailover, "maxFailover", -1, "Max upstream proxies tried per request (default 5)")
	fs.IntVar(&chainLength, "chainLength", -1, "Route each tunnel through N chained proxies (default 1 = single hop)")
	fs.StringVar(&udpMode, "udpMode", "", "SOCKS5 UDP egress: direct|off (default direct; never through the pool)")
	fs.StringVar(&selectionPolicy, "selectionPolicy", "", "Upstream selection: rotate|stable (default rotate)")
	fs.StringVar(&stickyHeader, "stickyHeader", "", "Request header for session affinity (empty = off)")
	fs.DurationVar(&stickyTTL, "stickyTTL", -1, "Sliding TTL of a sticky-session pin (default 10m)")
	fs.StringVar(&sourcesArg, "sources", "", "Comma-separated proxy-list URLs (replaces the built-in sources)")
	fs.StringVar(&honeypotArg, "honeypot", "", "Content-tamper detection: true|false (default true)")
	fs.StringVar(&geoArg, "geo", "", "Background geo/ASN enrichment via online lookup: true|false (default true)")
	fs.StringVar(&discoverArg, "discover", "", "Background neighbor-discovery job (scan /24 neighbors of known proxies through the pool): true|false (default false)")
	fs.DurationVar(&discoverInterval, "discoverInterval", -1, "Discovery cadence (default 30m; 0 = continuous, pass after pass)")
	fs.IntVar(&discoverMinDensity, "discoverMinDensity", -1, "Min known proxies in a /24 to scan its neighbors (default 3; --discoverScan only)")
	fs.IntVar(&discoverExpandSample, "discoverExpandSample", -1, "Known proxies sampled per pass for validate-only expansion (default 400)")
	fs.IntVar(&discoverSeqSpan, "discoverSeqSpan", -1, "Sequential-IP span: test ip ± N on the same port (default 4)")
	fs.IntVar(&discoverPortWindow, "discoverPortWindow", -1, "Port-window: test port ± N on the same host (default 6)")
	fs.IntVar(&discoverAdaptiveRounds, "discoverAdaptiveRounds", -1, "Follow-up rounds that widen around each found proxy to grab whole blocks (default 2; 0 off)")
	fs.StringVar(&discoverGapFillArg, "discoverGapFill", "", "Sweep the full port range of top port-farm hosts to fill gaps: true|false (default true)")
	fs.IntVar(&discoverGapFillHosts, "discoverGapFillHosts", -1, "Number of top port-farm hosts to gap-fill per pass (default 8)")
	fs.StringVar(&discoverScanArg, "discoverScan", "", "Also run the expensive /24 neighbor port-scan (low yield): true|false (default false)")
	fs.StringVar(&proxyUser, "proxyUser", "", "Relay/SOCKS auth username (enables auth when set)")
	fs.StringVar(&proxyPass, "proxyPass", "", "Relay/SOCKS auth password")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	if configPath != "" {
		if err := loadFile(configPath, cfg); err != nil {
			return nil, err
		}
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "checkViaXrok":
			cfg.CheckViaXrok = ownedXrok
		case "checkServiceDeep":
			cfg.CheckServiceDeep = ownedDeep
		case "checkSignedHoneypot":
			cfg.CheckSignedHoneypot = ownedSignedHoneypot
			cfg.CheckSignedHoneypotSet = true
		case "checkServiceURL":
			cfg.CheckServiceURL = ownedURL
		case "checkServicePlainURL":
			cfg.CheckServicePlainURL = ownedPlainURL
		case "checkPlainPortRange":
			cfg.CheckPlainPortRange = plainPortRange
		case "checkServiceCA":
			cfg.CheckServiceCA = ownedCA
		case "xrokBinary":
			cfg.XrokBinary = xrokBin
		case "xrokConfig":
			cfg.XrokConfig = xrokConfig
		case "listenHTTPS":
			cfg.ListenHTTPS = listenHTTPS
		case "listenHTTP":
			cfg.ListenHTTP = listenHTTP
		case "advertiseHost":
			cfg.AdvertiseHost = advertiseHost
		case "tlsCert":
			cfg.TLSCert = tlsCert
		case "tlsKey":
			cfg.TLSKey = tlsKey
		case "signingKeyFile":
			cfg.SigningKeyFile = signingKeyFile
		}
	})
	if cfg.CheckViaXrok && cfg.CheckServiceURL != "" {
		return nil, fmt.Errorf("checkViaXrok and checkServiceURL are mutually exclusive")
	}
	if cfg.CheckServiceDeep && !cfg.CheckViaXrok && cfg.CheckServiceURL == "" {
		return nil, fmt.Errorf("checkServiceDeep requires checkViaXrok or checkServiceURL")
	}
	if cfg.CheckPlainPortRange == "" {
		cfg.CheckPlainPortRange = "9000-9019"
	}
	if _, _, err := ParsePortRange(cfg.CheckPlainPortRange); err != nil {
		return nil, err
	}

	if maxCandidates >= 0 {
		cfg.MaxCandidates = maxCandidates
	}
	if workers >= 0 {
		cfg.Workers = workers
	}
	if timeout >= 0 {
		cfg.Timeout = timeout
	}
	if connectTimeout >= 0 {
		cfg.ConnectTimeout = connectTimeout
	}
	if checkInterval >= 0 {
		cfg.CheckInterval = checkInterval
	}
	if maxProxyAge >= 0 {
		cfg.MaxProxyAge = maxProxyAge
	}
	if maxRecheckInterval >= 0 {
		cfg.MaxRecheckInterval = maxRecheckInterval
	}
	if dbPath != "" {
		cfg.DBPath = dbPath
	}
	if relayAddr != "" {
		cfg.RelayAddr = relayAddr
	}
	if apiAddr != "" {
		cfg.APIAddr = apiAddr
	}
	if socksAddr != "" {
		if socksAddr == "off" || socksAddr == "none" {
			cfg.SocksAddr = ""
		} else {
			cfg.SocksAddr = socksAddr
		}
	}
	if maxFailover >= 0 {
		cfg.MaxFailover = maxFailover
	}
	if chainLength >= 1 {
		cfg.ChainLength = chainLength
	}
	if stickyHeader != "" {
		cfg.StickyHeader = stickyHeader
	}
	if stickyTTL >= 0 {
		cfg.StickyTTL = stickyTTL
	}
	if sourcesArg != "" {
		cfg.Sources = splitCommaTrim(sourcesArg)
	}
	if honeypotArg != "" {
		cfg.HoneypotCheck = honeypotArg == "true" || honeypotArg == "1" || honeypotArg == "yes"
	}
	if geoArg != "" {
		cfg.GeoLookup = geoArg == "true" || geoArg == "1" || geoArg == "yes"
	}
	if discoverArg != "" {
		cfg.Discover = discoverArg == "true" || discoverArg == "1" || discoverArg == "yes"
	}
	if discoverInterval >= 0 {
		cfg.DiscoverInterval = discoverInterval
	}
	if discoverMinDensity >= 0 {
		cfg.DiscoverMinDensity = discoverMinDensity
	}
	if discoverExpandSample >= 0 {
		cfg.DiscoverExpandSample = discoverExpandSample
	}
	if discoverSeqSpan >= 0 {
		cfg.DiscoverSeqSpan = discoverSeqSpan
	}
	if discoverPortWindow >= 0 {
		cfg.DiscoverPortWindow = discoverPortWindow
	}
	if discoverAdaptiveRounds >= 0 {
		cfg.DiscoverAdaptiveRounds = discoverAdaptiveRounds
	}
	if discoverGapFillArg != "" {
		cfg.DiscoverGapFill = discoverGapFillArg == "true" || discoverGapFillArg == "1" || discoverGapFillArg == "yes"
	}
	if discoverGapFillHosts >= 0 {
		cfg.DiscoverGapFillHosts = discoverGapFillHosts
	}
	if discoverScanArg != "" {
		cfg.DiscoverScan = discoverScanArg == "true" || discoverScanArg == "1" || discoverScanArg == "yes"
	}
	if proxyUser != "" {
		cfg.ProxyUser = proxyUser
	}
	if proxyPass != "" {
		cfg.ProxyPass = proxyPass
	}

	if cfg.MaxCandidates > 0 && cfg.MaxCandidates < 4 {
		return nil, fmt.Errorf("maxCandidates must be 0 or at least 4 (all scan proxy types)")
	}
	if udpMode != "" {
		cfg.UDPMode = udpMode
	}
	if cfg.UDPMode != "direct" && cfg.UDPMode != "off" {
		return nil, fmt.Errorf("udpMode must be direct or off")
	}
	if selectionPolicy != "" {
		cfg.SelectionPolicy = selectionPolicy
	}
	if cfg.SelectionPolicy != "rotate" && cfg.SelectionPolicy != "stable" {
		return nil, fmt.Errorf("selectionPolicy must be rotate or stable")
	}
	if cfg.SelectionPolicy == "stable" && cfg.ChainLength > 1 {
		return nil, fmt.Errorf("stable selection requires chainLength=1")
	}
	return cfg, nil
}

func loadFile(path string, cfg *Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".json":
		return loadJSON(data, cfg)
	case ".ini", ".conf", ".cfg", "":
		return loadINI(data, cfg)
	default:
		return fmt.Errorf("unsupported config file format: %s", ext)
	}
}

type fileConfig struct {
	CheckViaXrok         *bool     `json:"checkViaXrok"`
	CheckServiceURL      *string   `json:"checkServiceURL"`
	CheckServiceCA       *string   `json:"checkServiceCA"`
	CheckServiceDeep     *bool     `json:"checkServiceDeep"`
	CheckSignedHoneypot  *bool     `json:"checkSignedHoneypot"`
	CheckServicePlainURL *string   `json:"checkServicePlainURL"`
	CheckPlainPortRange  *string   `json:"checkPlainPortRange"`
	XrokBinary           *string   `json:"xrokBinary"`
	XrokConfig           *string   `json:"xrokConfig"`
	ListenHTTPS          *string   `json:"listenHTTPS"`
	ListenHTTP           *string   `json:"listenHTTP"`
	AdvertiseHost        *string   `json:"advertiseHost"`
	TLSCert              *string   `json:"tlsCert"`
	TLSKey               *string   `json:"tlsKey"`
	SigningKeyFile       *string   `json:"signingKeyFile"`
	MaxCandidates        *int      `json:"maxCandidates"`
	Workers              *int      `json:"workers"`
	Timeout              *string   `json:"timeout"`
	ConnectTimeout       *string   `json:"connectTimeout"`
	DBPath               *string   `json:"dbPath"`
	CheckInterval        *string   `json:"checkInterval"`
	MaxProxyAge          *string   `json:"maxProxyAge"`
	MaxRecheckInterval   *string   `json:"maxRecheckInterval"`
	RelayAddr            *string   `json:"relayAddr"`
	APIAddr              *string   `json:"apiAddr"`
	SocksAddr            *string   `json:"socksAddr"`
	MaxFailover          *int      `json:"maxFailover"`
	ChainLength          *int      `json:"chainLength"`
	UDPMode              *string   `json:"udpMode"`
	SelectionPolicy      *string   `json:"selectionPolicy"`
	StickyHeader         *string   `json:"stickyHeader"`
	StickyTTL            *string   `json:"stickyTTL"`
	Sources              *[]string `json:"sources"`
	HoneypotCheck        *bool     `json:"honeypotCheck"`
	GeoLookup            *bool     `json:"geoLookup"`
	ProxyUser            *string   `json:"proxyUser"`
	ProxyPass            *string   `json:"proxyPass"`
}

// splitCommaTrim splits a comma-separated list, trimming blanks.
func splitCommaTrim(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func loadJSON(data []byte, cfg *Config) error {
	var fc fileConfig
	if err := json.Unmarshal(data, &fc); err != nil {
		return err
	}
	return applyFileConfig(fc, cfg)
}

func loadINI(data []byte, cfg *Config) error {
	var fc fileConfig
	section := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		val = strings.Trim(val, `"'`)

		// Section-qualified key: an INI [database] path = ... section.
		if section == "database" && key == "path" && fc.DBPath == nil {
			fc.DBPath = &val
			continue
		}

		switch key {
		case "checkviaxrok", "checkservicedeep", "checksignedhoneypot":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return fmt.Errorf("invalid %s: %w", key, err)
			}
			switch key {
			case "checkviaxrok":
				fc.CheckViaXrok = &b
			case "checkservicedeep":
				fc.CheckServiceDeep = &b
			default:
				fc.CheckSignedHoneypot = &b
			}
		case "checkserviceurl":
			fc.CheckServiceURL = &val
		case "checkserviceplainurl":
			fc.CheckServicePlainURL = &val
		case "checkplainportrange":
			fc.CheckPlainPortRange = &val
		case "checkserviceca":
			fc.CheckServiceCA = &val
		case "xrokbinary":
			fc.XrokBinary = &val
		case "xrokconfig":
			fc.XrokConfig = &val
		case "listenhttps":
			fc.ListenHTTPS = &val
		case "listenhttp":
			fc.ListenHTTP = &val
		case "advertisehost":
			fc.AdvertiseHost = &val
		case "tlscert":
			fc.TLSCert = &val
		case "tlskey":
			fc.TLSKey = &val
		case "signingkeyfile":
			fc.SigningKeyFile = &val
		case "maxcandidates":
			v, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("invalid maxCandidates: %w", err)
			}
			fc.MaxCandidates = &v
		case "workers":
			v, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("invalid workers value %q: %w", val, err)
			}
			if fc.Workers == nil {
				w := v
				fc.Workers = &w
			}
		case "timeout":
			if fc.Timeout == nil {
				fc.Timeout = &val
			}
		case "connecttimeout":
			if fc.ConnectTimeout == nil {
				fc.ConnectTimeout = &val
			}
		case "dbpath", "db.path":
			if fc.DBPath == nil {
				fc.DBPath = &val
			}
		case "checkinterval":
			if fc.CheckInterval == nil {
				fc.CheckInterval = &val
			}
		case "maxproxyage":
			if fc.MaxProxyAge == nil {
				fc.MaxProxyAge = &val
			}
		case "maxrecheckinterval":
			if fc.MaxRecheckInterval == nil {
				fc.MaxRecheckInterval = &val
			}
		case "relayaddr":
			if fc.RelayAddr == nil {
				fc.RelayAddr = &val
			}
		case "apiaddr":
			if fc.APIAddr == nil {
				fc.APIAddr = &val
			}
		case "socksaddr":
			if fc.SocksAddr == nil {
				fc.SocksAddr = &val
			}
		case "maxfailover":
			v, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("invalid maxFailover value %q: %w", val, err)
			}
			if fc.MaxFailover == nil {
				fc.MaxFailover = &v
			}
		case "chainlength":
			v, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("invalid chainLength value %q: %w", val, err)
			}
			if fc.ChainLength == nil {
				fc.ChainLength = &v
			}
		case "udpmode":
			fc.UDPMode = &val
		case "selectionpolicy":
			fc.SelectionPolicy = &val
		case "stickyheader":
			if fc.StickyHeader == nil {
				fc.StickyHeader = &val
			}
		case "sources":
			if fc.Sources == nil {
				s := splitCommaTrim(val)
				fc.Sources = &s
			}
		case "honeypotcheck":
			if fc.HoneypotCheck == nil {
				b := val == "true" || val == "1" || val == "yes"
				fc.HoneypotCheck = &b
			}
		case "geolookup":
			if fc.GeoLookup == nil {
				b := val == "true" || val == "1" || val == "yes"
				fc.GeoLookup = &b
			}
		case "stickyttl":
			if fc.StickyTTL == nil {
				fc.StickyTTL = &val
			}
		case "proxyuser":
			if fc.ProxyUser == nil {
				fc.ProxyUser = &val
			}
		case "proxypass":
			if fc.ProxyPass == nil {
				fc.ProxyPass = &val
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return applyFileConfig(fc, cfg)
}

func applyFileConfig(fc fileConfig, cfg *Config) error {
	if fc.CheckViaXrok != nil {
		cfg.CheckViaXrok = *fc.CheckViaXrok
	}
	if fc.CheckServiceURL != nil {
		cfg.CheckServiceURL = *fc.CheckServiceURL
	}
	if fc.CheckServiceCA != nil {
		cfg.CheckServiceCA = *fc.CheckServiceCA
	}
	if fc.CheckServiceDeep != nil {
		cfg.CheckServiceDeep = *fc.CheckServiceDeep
	}
	if fc.CheckSignedHoneypot != nil {
		cfg.CheckSignedHoneypot = *fc.CheckSignedHoneypot
		cfg.CheckSignedHoneypotSet = true
	}
	if fc.CheckServicePlainURL != nil {
		cfg.CheckServicePlainURL = *fc.CheckServicePlainURL
	}
	if fc.CheckPlainPortRange != nil {
		cfg.CheckPlainPortRange = *fc.CheckPlainPortRange
	}
	if fc.XrokBinary != nil {
		cfg.XrokBinary = *fc.XrokBinary
	}
	if fc.XrokConfig != nil {
		cfg.XrokConfig = *fc.XrokConfig
	}
	if fc.ListenHTTPS != nil {
		cfg.ListenHTTPS = *fc.ListenHTTPS
	}
	if fc.ListenHTTP != nil {
		cfg.ListenHTTP = *fc.ListenHTTP
	}
	if fc.AdvertiseHost != nil {
		cfg.AdvertiseHost = *fc.AdvertiseHost
	}
	if fc.TLSCert != nil {
		cfg.TLSCert = *fc.TLSCert
	}
	if fc.TLSKey != nil {
		cfg.TLSKey = *fc.TLSKey
	}
	if fc.SigningKeyFile != nil {
		cfg.SigningKeyFile = *fc.SigningKeyFile
	}
	if fc.UDPMode != nil {
		cfg.UDPMode = *fc.UDPMode
	}
	if fc.MaxCandidates != nil {
		if *fc.MaxCandidates < 0 {
			return fmt.Errorf("maxCandidates must be nonnegative")
		}
		cfg.MaxCandidates = *fc.MaxCandidates
	}
	if fc.SelectionPolicy != nil {
		cfg.SelectionPolicy = *fc.SelectionPolicy
	}
	if fc.Workers != nil {
		if *fc.Workers < 0 {
			return fmt.Errorf("workers must be non-negative")
		}
		cfg.Workers = *fc.Workers
	}
	if fc.Timeout != nil {
		d, err := time.ParseDuration(*fc.Timeout)
		if err != nil {
			return fmt.Errorf("invalid timeout value %q: %w", *fc.Timeout, err)
		}
		cfg.Timeout = d
	}
	if fc.ConnectTimeout != nil {
		d, err := time.ParseDuration(*fc.ConnectTimeout)
		if err != nil {
			return fmt.Errorf("invalid connectTimeout value %q: %w", *fc.ConnectTimeout, err)
		}
		cfg.ConnectTimeout = d
	}
	if fc.DBPath != nil {
		cfg.DBPath = *fc.DBPath
	}
	if fc.CheckInterval != nil {
		d, err := time.ParseDuration(*fc.CheckInterval)
		if err != nil {
			return fmt.Errorf("invalid checkInterval value %q: %w", *fc.CheckInterval, err)
		}
		cfg.CheckInterval = d
	}
	if fc.RelayAddr != nil {
		cfg.RelayAddr = *fc.RelayAddr
	}
	if fc.APIAddr != nil {
		cfg.APIAddr = *fc.APIAddr
	}
	if fc.SocksAddr != nil {
		// Same off/none → "" (disabled) normalization the CLI flag gets, so disabling the
		// SOCKS listener via a config file doesn't become net.Listen("tcp","off") at startup.
		if *fc.SocksAddr == "off" || *fc.SocksAddr == "none" {
			cfg.SocksAddr = ""
		} else {
			cfg.SocksAddr = *fc.SocksAddr
		}
	}
	if fc.MaxFailover != nil {
		if *fc.MaxFailover < 0 {
			return fmt.Errorf("maxFailover must be non-negative")
		}
		cfg.MaxFailover = *fc.MaxFailover
	}
	if fc.ChainLength != nil {
		if *fc.ChainLength < 1 {
			return fmt.Errorf("chainLength must be >= 1")
		}
		cfg.ChainLength = *fc.ChainLength
	}
	if fc.StickyHeader != nil {
		cfg.StickyHeader = *fc.StickyHeader
	}
	if fc.StickyTTL != nil {
		d, err := time.ParseDuration(*fc.StickyTTL)
		if err != nil {
			return fmt.Errorf("invalid stickyTTL value %q: %w", *fc.StickyTTL, err)
		}
		cfg.StickyTTL = d
	}
	if fc.Sources != nil {
		cfg.Sources = *fc.Sources
	}
	if fc.HoneypotCheck != nil {
		cfg.HoneypotCheck = *fc.HoneypotCheck
	}
	if fc.GeoLookup != nil {
		cfg.GeoLookup = *fc.GeoLookup
	}
	if fc.MaxProxyAge != nil {
		d, err := time.ParseDuration(*fc.MaxProxyAge)
		if err != nil {
			return fmt.Errorf("invalid maxProxyAge value %q: %w", *fc.MaxProxyAge, err)
		}
		cfg.MaxProxyAge = d
	}
	if fc.MaxRecheckInterval != nil {
		d, err := time.ParseDuration(*fc.MaxRecheckInterval)
		if err != nil {
			return fmt.Errorf("invalid maxRecheckInterval value %q: %w", *fc.MaxRecheckInterval, err)
		}
		cfg.MaxRecheckInterval = d
	}
	if fc.ProxyUser != nil {
		cfg.ProxyUser = *fc.ProxyUser
	}
	if fc.ProxyPass != nil {
		cfg.ProxyPass = *fc.ProxyPass
	}
	return nil
}

// ParsePortRange parses an inclusive "lo-hi" port range (e.g. "9000-9019") used for the xrok
// raw-TCP plaintext passthrough. A single value "9000" is treated as "9000-9000".
func ParsePortRange(s string) (int, int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, fmt.Errorf("empty port range")
	}
	loStr, hiStr, ok := strings.Cut(s, "-")
	if !ok {
		loStr, hiStr = s, s
	}
	lo, err := strconv.Atoi(strings.TrimSpace(loStr))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid port range %q: %w", s, err)
	}
	hi, err := strconv.Atoi(strings.TrimSpace(hiStr))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid port range %q: %w", s, err)
	}
	if lo <= 0 || hi <= 0 || lo > 65535 || hi > 65535 || hi < lo {
		return 0, 0, fmt.Errorf("invalid port range %q: ports must be 1-65535 and lo<=hi", s)
	}
	return lo, hi, nil
}
