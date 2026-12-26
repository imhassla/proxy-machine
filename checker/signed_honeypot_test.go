package checker

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxymachine/config"
	"proxymachine/db"
	"proxymachine/pkg/checkservice"
)

// ownedPlaintextFixture stands up the owned signed check service behind a TLS front (the
// HTTPS liveness leg) and a plaintext HTTP front (the signed plaintext integrity leg), and
// returns a CheckManager wired to both plus the egress IP the service stamps as the proxy's
// observed origin. Both fronts set X-Real-IP the way xrok does on the real tunnel. The service
// serves the IDENTICAL signed /probe on both, so the pinned Ed25519 key verifies either leg.
func ownedPlaintextFixture(t *testing.T, cfg *config.Config, d *db.DB) (*CheckManager, string) {
	t.Helper()
	const egress = "5.6.7.8"
	s, err := checkservice.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Emulate the real xrok tunnel: it stamps X-Real-IP with its socket peer (the proxy's
		// egress) and APPENDS that peer to the X-Forwarded-For chain. The signed service strips
		// exactly that trailing peer, so a forwarding proxy's own XFF (e.g. a leaked client IP)
		// survives into the Observation and drives the anonymity/leak classification.
		r.Header.Set("X-Real-IP", egress)
		if prior := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); prior != "" {
			r.Header.Set("X-Forwarded-For", prior+", "+egress)
		} else {
			r.Header.Set("X-Forwarded-For", egress)
		}
		s.ServeHTTP(w, r)
	})
	tlsFront := httptest.NewTLSServer(handler)
	t.Cleanup(tlsFront.Close)
	plainFront := httptest.NewServer(handler)
	t.Cleanup(plainFront.Close)

	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsFront.TLS.Certificates[0].Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	cm := New(cfg, d)
	cm.IPURLs, cm.TestURLs, cm.ListURLs = nil, nil, nil
	if err := cm.UseOwnedService(s.Descriptor(tlsFront.URL), ca); err != nil {
		t.Fatal(err)
	}
	if err := cm.UseOwnedPlaintext(s.Descriptor(plainFront.URL)); err != nil {
		t.Fatal(err)
	}
	if !cm.owned.HoneypotGate() {
		t.Fatal("plaintext honeypot gate not armed")
	}
	return cm, egress
}

// faithfulProxy relays BOTH a CONNECT tunnel (the HTTPS leg) and an absolute-form plaintext
// GET (the plaintext leg) truthfully. extraHeaders, if set, are injected on the relayed
// plaintext request — used to simulate a proxy that reveals itself (Via) or leaks our IP (XFF).
func faithfulProxy(t *testing.T, extraHeaders map[string]string) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectHandler(w, r)
			return
		}
		req, err := http.NewRequest(r.Method, r.URL.String(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Header = r.Header.Clone()
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(ts.Close)
	return strings.TrimPrefix(ts.URL, "http://")
}

// substitutingHoneypot relays TLS (CONNECT) faithfully — so it PASSES the HTTPS/443 leg — but
// SUBSTITUTES a $_SERVER-style dump for any plaintext request (the exact observed honeypot
// behaviour). The dump is a 200 that is not a validly signed Observation → ErrTampered.
func substitutingHoneypot(t *testing.T) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectHandler(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "REMOTE_ADDR=203.0.113.9\nHTTP_HOST="+r.Host+"\nREQUEST_METHOD="+r.Method+"\n")
	}))
	t.Cleanup(ts.Close)
	return strings.TrimPrefix(ts.URL, "http://")
}

// plaintextUnreachableProxy relays TLS (CONNECT) faithfully but cannot carry plaintext to our
// service (answers 502). The plaintext leg is then INCONCLUSIVE — integrity is not positively
// confirmed — so the proxy must not be served, but it is NOT a honeypot (no quarantine).
func plaintextUnreachableProxy(t *testing.T) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectHandler(w, r)
			return
		}
		http.Error(w, "cannot fetch", http.StatusBadGateway)
	}))
	t.Cleanup(ts.Close)
	return strings.TrimPrefix(ts.URL, "http://")
}

func ownedCfg() *config.Config {
	return &config.Config{Workers: 1, Timeout: 3 * time.Second, ConnectTimeout: time.Second}
}

// (a) A substituting/echo proxy: faithful on TLS but tampering on plaintext → honeypot verdict,
// then (driving the exact DB call RunCycle makes) quarantined, absent from GetProxiesByType,
// and un-re-addable.
func TestSignedHoneypot_SubstitutingProxyQuarantinedAndExcluded(t *testing.T) {
	d := newTestDB(t)
	cm, egress := ownedPlaintextFixture(t, ownedCfg(), d)
	addr := substitutingHoneypot(t)
	job := proxyJob{typ: "http", addr: addr}
	// Pretend it had previously validated and was in the served pool.
	if err := d.StoreProxy("http", addr, 0.1, "2030-01-01 00:00:00"); err != nil {
		t.Fatal(err)
	}

	sip := "1.1.1.1" // our egress, distinct from what the proxy presents (egress)
	if sip == egress {
		t.Fatal("test self-IP must differ from the fixture egress")
	}
	rt, tier, ok, reason := cm.check(context.Background(), sip, job)
	if ok || tier != "" || !strings.Contains(reason, "honeypot") {
		t.Fatalf("substituting proxy not flagged honeypot: rt=%v tier=%q ok=%v reason=%q", rt, tier, ok, reason)
	}

	// Enforce exactly as the cycle consumer does.
	if err := d.Quarantine(job.typ, job.addr, reason); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetProxiesByType("http"); len(got) != 0 {
		t.Fatalf("quarantined honeypot still served by GetProxiesByType: %v", got)
	}
	if rows, _ := d.GetProxyRows("http"); len(rows) != 0 {
		t.Fatalf("quarantined honeypot still in GetProxyRows: %v", rows)
	}
	// NON-DELETING: quarantine shadows at read time; the live row must still PHYSICALLY exist
	// (CountByType counts the raw table without the quarantine exclusion).
	if n, err := d.CountByType("http"); err != nil || n != 1 {
		t.Fatalf("CountByType = %d, %v; want the live row still physically present (1), quarantine must not delete", n, err)
	}
	// Cannot be re-added.
	if err := d.StoreProxyTier("http", addr, 0.05, "2031-01-01 00:00:00", "elite"); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetProxiesByType("http"); len(got) != 0 {
		t.Fatalf("quarantined honeypot was re-added: %v", got)
	}
	if q, err := d.IsQuarantined("http", addr); err != nil || !q {
		t.Fatalf("IsQuarantined = %v, %v; want true, nil", q, err)
	}
}

// (b) A faithful relay is KEPT, with the anonymity tier read from the signed plaintext
// Observation (elite with no revealing headers; anonymous when it adds one). A transparent
// proxy that LEAKS our egress IP is a plain REJECT (NOT a honeypot): ok=false, no quarantine,
// and it stays re-check eligible — only genuine tamper/substitution is quarantined.
func TestSignedHoneypot_FaithfulProxyKeptWithTier(t *testing.T) {
	d := newTestDB(t)
	cm, _ := ownedPlaintextFixture(t, ownedCfg(), d)
	sip := "1.1.1.1"

	t.Run("elite", func(t *testing.T) {
		addr := faithfulProxy(t, nil)
		rt, tier, ok, reason := cm.check(context.Background(), sip, proxyJob{typ: "http", addr: addr})
		if !ok || tier != "elite" || reason != "" || rt < 0 {
			t.Fatalf("faithful elite proxy: rt=%v tier=%q ok=%v reason=%q", rt, tier, ok, reason)
		}
	})
	t.Run("anonymous", func(t *testing.T) {
		addr := faithfulProxy(t, map[string]string{"Via": "1.1 proxy"})
		_, tier, ok, reason := cm.check(context.Background(), sip, proxyJob{typ: "http", addr: addr})
		if !ok || tier != "anonymous" || reason != "" {
			t.Fatalf("faithful anonymous proxy: tier=%q ok=%v reason=%q", tier, ok, reason)
		}
	})
	t.Run("transparent_leak_reject_not_quarantined", func(t *testing.T) {
		addr := faithfulProxy(t, map[string]string{"X-Forwarded-For": sip}) // echoes OUR IP
		_, _, ok, reason := cm.check(context.Background(), sip, proxyJob{typ: "http", addr: addr})
		// Leaking/transparent = plain reject: ok=false AND empty reason (no quarantine verdict).
		if ok || reason != "" {
			t.Fatalf("transparent/leaking proxy: ok=%v reason=%q; want plain reject (ok=false, empty reason, NO quarantine)", ok, reason)
		}
		// It must NOT be quarantined...
		if q, _ := d.IsQuarantined("http", addr); q {
			t.Fatalf("leaking proxy was quarantined; policy = reject only")
		}
		if list, _ := d.QuarantinedList(); len(list) != 0 {
			t.Fatalf("leaking proxy created a quarantine row: %+v", list)
		}
		// ...and must stay re-check eligible: storable and served later.
		if err := d.StoreProxy("http", addr, 0.1, "2030-01-01 00:00:00"); err != nil {
			t.Fatal(err)
		}
		got, _ := d.GetProxiesByType("http")
		found := false
		for _, p := range got {
			if p == addr {
				found = true
			}
		}
		if !found {
			t.Fatalf("leaking proxy not re-addable/servable (should be re-check eligible): %v", got)
		}
	})
}

// (c) A proxy whose signed plaintext leg cannot be reached (all signed "canaries" unreachable)
// is NOT treated as clean: integrity is not positively confirmed, so it is not served — but it
// is not a honeypot, so it is not quarantined.
func TestSignedHoneypot_UnconfirmedPlaintextNotServed(t *testing.T) {
	d := newTestDB(t)
	cm, _ := ownedPlaintextFixture(t, ownedCfg(), d)
	addr := plaintextUnreachableProxy(t)
	job := proxyJob{typ: "http", addr: addr}

	_, tier, ok, reason := cm.check(context.Background(), "1.1.1.1", job)
	if ok {
		t.Fatalf("proxy served despite unconfirmed plaintext integrity: tier=%q", tier)
	}
	if reason != "" {
		t.Fatalf("inconclusive plaintext must NOT quarantine, got reason=%q", reason)
	}
	// Nothing should have been quarantined by merely being inconclusive.
	if list, _ := d.QuarantinedList(); len(list) != 0 {
		t.Fatalf("inconclusive proxy was quarantined: %+v", list)
	}
}

// Gate-off (no plaintext descriptor): the owned path keeps its prior HTTPS-only behaviour
// (tier "unknown", no honeypot probe, no quarantine) — the new feature is inert by default
// until a plaintext descriptor is armed.
func TestSignedHoneypot_GateOffPreservesHTTPSOnly(t *testing.T) {
	s, err := checkservice.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Real-IP", "5.6.7.8")
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.TLS.Certificates[0].Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	cm := New(ownedCfg(), newTestDB(t))
	cm.IPURLs, cm.TestURLs, cm.ListURLs = nil, nil, nil
	if err := cm.UseOwnedService(s.Descriptor(ts.URL), ca); err != nil {
		t.Fatal(err)
	}
	if cm.owned.HoneypotGate() {
		t.Fatal("gate must be off without a plaintext descriptor")
	}
	// A proxy that substitutes plaintext but relays TLS still PASSES here (gate off, HTTPS-only),
	// with tier "" and no quarantine — proving the honeypot probe is genuinely inert by default.
	addr := substitutingHoneypot(t)
	_, tier, ok, reason := cm.check(context.Background(), "1.1.1.1", proxyJob{typ: "http", addr: addr})
	if !ok || tier != "" || reason != "" {
		t.Fatalf("gate-off owned check: tier=%q ok=%v reason=%q; want elite-unknown pass, no quarantine", tier, ok, reason)
	}
}
