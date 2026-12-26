package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxymachine/api"
	"proxymachine/checker"
	"proxymachine/config"
	"proxymachine/db"
	"proxymachine/pkg/checkservice"
	"proxymachine/pkg/relay"
)

// stopServer gracefully shuts a server down with a bounded deadline (vet-clean cancel).
func stopServer(stop func(context.Context) error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = stop(ctx)
}

// TestEndToEndPipeline wires the REAL components — checker → db → api → relay — with
// fakes only at the network boundary, proving the revived pipeline works together:
// a scanned ip:port is validated, persisted, served by the API, and used by the relay
// to forward a real client request to an origin.
func TestEndToEndPipeline(t *testing.T) {
	// Fake "httpbin/ip": returns our self-IP directly, but a DIFFERENT origin when the
	// request arrived through the proxy (Via header) — the checker's anonymity oracle.
	const selfIP, proxiedIP = "1.2.3.4", "5.6.7.8"
	ipbin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := selfIP
		if r.Header.Get("Via") != "" {
			origin = proxiedIP
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"origin":%q}`, origin)
	}))
	defer ipbin.Close()

	// Fake origin the relay's client ultimately wants to reach.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ORIGIN_OK")
	}))
	defer origin.Close()

	// Fake HTTP forward proxy: forwards the (absolute-URL) request, stamping Via. Used by
	// BOTH the checker (to validate it) and the relay (to serve through it).
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out, err := http.NewRequest(r.Method, r.URL.String(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		out.Header = r.Header.Clone()
		out.Header.Set("Via", "1.1 test-proxy")
		resp, err := http.DefaultClient.Do(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}))
	defer upstream.Close()
	proxyAddr := strings.TrimPrefix(upstream.URL, "http://")

	// Real DB; seed the scanner's output (as if a scan found this open ip:port).
	database, err := db.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Init(); err != nil {
		t.Fatal(err)
	}
	if err := database.EnsureScanResultsTable(); err != nil {
		t.Fatal(err)
	}
	if err := database.StoreScanResults([]string{proxyAddr}); err != nil {
		t.Fatal(err)
	}

	// Real checker, validation endpoints pointed at the fakes; run ONE cycle.
	cfg := &config.Config{Workers: 4, Timeout: 5 * time.Second}
	mgr := checker.New(cfg, database)
	mgr.IPURLs, mgr.TestURLs, mgr.ListURLs = []string{ipbin.URL}, []string{ipbin.URL}, nil
	mgr.RunCycle(context.Background())

	// Stage 1 — checker→db: the scanned proxy validated as http and persisted; the scan
	// result was consumed.
	if got, _ := database.GetProxiesByType("http"); len(got) != 1 || got[0] != proxyAddr {
		t.Fatalf("checker→db: http table = %v, want [%s]", got, proxyAddr)
	}
	if left, _ := database.GetScanResults(); len(left) != 0 {
		t.Fatalf("scan results not consumed: %v", left)
	}

	// Stage 2 — db→api: the API serves the validated proxy with metadata.
	apiSrv := api.New("127.0.0.1:18020", mgr, database, nil)
	go func() { _ = apiSrv.Start() }()
	defer stopServer(apiSrv.Stop)
	waitReady(t, "http://127.0.0.1:18020/health")

	resp, err := http.Get("http://127.0.0.1:18020/proxy/http?format=json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []db.ProxyRow
	json.NewDecoder(resp.Body).Decode(&rows)
	resp.Body.Close()
	if len(rows) != 1 || rows[0].Proxy != proxyAddr || rows[0].LastChecked == "" {
		t.Fatalf("db→api: /proxy/http = %+v, want the validated proxy with metadata", rows)
	}

	// Stage 3 — relay: a real client request through the relay is forwarded via the
	// validated upstream proxy to the origin.
	relayCfg := &config.Config{RelayAddr: "127.0.0.1:18021", Timeout: 5 * time.Second}
	relaySrv := relay.New(relayCfg, mgr, database, nil)
	go func() { _ = relaySrv.Start() }()
	defer stopServer(relaySrv.Stop)

	relayURL, _ := url.Parse("http://127.0.0.1:18021")
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(relayURL)}, Timeout: 5 * time.Second}

	var body string
	var lastErr error
	for i := 0; i < 50; i++ { // relay may not be listening yet
		r, err := client.Get(origin.URL)
		if err != nil {
			lastErr = err
			time.Sleep(20 * time.Millisecond)
			continue
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		body, lastErr = string(b), nil
		break
	}
	if lastErr != nil {
		t.Fatalf("relay request failed: %v", lastErr)
	}
	if body != "ORIGIN_OK" {
		t.Fatalf("relay did not forward to origin through the validated proxy: body = %q", body)
	}
}

func waitReady(t *testing.T, healthURL string) {
	t.Helper()
	for i := 0; i < 50; i++ {
		resp, err := http.Get(healthURL)
		if err == nil && resp.StatusCode == http.StatusOK {
			resp.Body.Close()
			return
		}
		if resp != nil {
			resp.Body.Close()
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("server at %s not ready", healthURL)
}

// writeSelfSignedIPCert generates a self-signed cert whose SAN includes the given IP, writing
// cert PEM to certFile and caFile (the cert is its own root for pinning) and the EC key to
// keyFile. Mirrors how httptest's auto-cert carries IP SANs, so a bare-IP descriptor host
// verifies against the pinned CA without InsecureSkipVerify.
func writeSelfSignedIPCert(t *testing.T, certFile, keyFile, caFile, ip string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pm-check-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP(ip)},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	for f, b := range map[string][]byte{certFile: certPEM, caFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(f, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCheckServiceDirectListen exercises the direct public-listen mode: it serves the owned
// signed Service on ephemeral loopback HTTPS+HTTP listeners (no xrok) with a self-signed IP-SAN
// cert and a persisted signing key, and asserts (a) both printed descriptors share one pubkey
// and path, (b) a CA-pinned Client from each descriptor gets a valid signed Observation (IP-SAN
// verification over bare-IP host, no InsecureSkipVerify), (c) reloading the same signingKeyFile
// yields the same pubkey+path (stable descriptors across restarts).
func TestCheckServiceDirectListen(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	caFile := filepath.Join(dir, "ca.pem")
	signingKeyFile := filepath.Join(dir, "signing.key")
	writeSelfSignedIPCert(t, certFile, keyFile, caFile, "127.0.0.1")

	cfg := &config.Config{
		ListenHTTPS:    "127.0.0.1:0",
		ListenHTTP:     "127.0.0.1:0",
		AdvertiseHost:  "127.0.0.1",
		TLSCert:        certFile,
		TLSKey:         keyFile,
		SigningKeyFile: signingKeyFile,
		Timeout:        3 * time.Second,
		ConnectTimeout: time.Second,
	}

	// Capture stdout to read the two printed descriptors.
	origStdout := os.Stdout
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = pw
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runCheckServiceDirect(ctx, cfg) }()
	br := bufio.NewReader(pr)
	httpsDesc, err := br.ReadString('\n')
	if err != nil {
		os.Stdout = origStdout
		cancel()
		t.Fatalf("read https descriptor: %v", err)
	}
	httpDesc, err := br.ReadString('\n')
	os.Stdout = origStdout
	if err != nil {
		cancel()
		t.Fatalf("read http descriptor: %v", err)
	}
	t.Cleanup(func() { cancel(); <-done; _ = pw.Close(); _ = pr.Close() })
	httpsDesc = strings.TrimSpace(httpsDesc)
	httpDesc = strings.TrimSpace(httpDesc)

	// (a) same pubkey + same path; differ only in scheme/port.
	httpsBase, httpsKey, _ := strings.Cut(httpsDesc, "#")
	httpBase, httpKey, _ := strings.Cut(httpDesc, "#")
	if httpsKey == "" || httpsKey != httpKey {
		t.Fatalf("descriptors do not share a pubkey: https=%q http=%q", httpsDesc, httpDesc)
	}
	hu, err := url.Parse(httpsBase)
	if err != nil {
		t.Fatal(err)
	}
	pu, err := url.Parse(httpBase)
	if err != nil {
		t.Fatal(err)
	}
	if hu.Path != pu.Path || hu.Path == "" {
		t.Fatalf("descriptors do not share a path: https=%q http=%q", hu.Path, pu.Path)
	}
	if hu.Scheme != "https" || pu.Scheme != "http" {
		t.Fatalf("unexpected schemes: https=%q http=%q", hu.Scheme, pu.Scheme)
	}

	// (b) a CA-pinned client from each descriptor gets a valid signed Observation. The HTTPS
	// client proves bare-IP-host verification against the pinned self-signed IP-SAN cert.
	c, err := checkservice.NewClient(httpsDesc, caFile, 3*time.Second)
	if err != nil {
		t.Fatalf("NewClient(https): %v", err)
	}
	if _, err := c.Probe(ctx, "", time.Second, false); err != nil {
		t.Fatalf("HTTPS probe against CA-pinned IP-SAN cert failed: %v", err)
	}
	if err := c.SetPlaintextDescriptor(httpDesc); err != nil {
		t.Fatalf("SetPlaintextDescriptor: %v", err)
	}
	if _, err := c.ProbePlaintext(ctx, "", time.Second); err != nil {
		t.Fatalf("plaintext probe failed: %v", err)
	}

	// (c) reloading the same signing key file yields the same pubkey + path (stable descriptors).
	s1, err := checkservice.NewFromKeyFile(signingKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := checkservice.NewFromKeyFile(signingKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if s1.Descriptor("https://x") != s2.Descriptor("https://x") {
		t.Fatalf("signing key reload changed the descriptor: %q vs %q", s1.Descriptor("https://x"), s2.Descriptor("https://x"))
	}
	// And it must match the live service's descriptor (same key file).
	if s1.Descriptor("https://x") != "https://x"+hu.Path+"#"+httpsKey {
		t.Fatalf("reloaded descriptor %q does not match served %q", s1.Descriptor("https://x"), "https://x"+hu.Path+"#"+httpsKey)
	}
}

// TestDescriptorBasePortOmission checks the scheme-default port is omitted and an IPv6 host is
// bracketed.
func TestDescriptorBasePortOmission(t *testing.T) {
	for _, tc := range []struct{ scheme, host, port, def, want string }{
		{"https", "175.41.174.100", "443", "443", "https://175.41.174.100"},
		{"http", "175.41.174.100", "80", "80", "http://175.41.174.100"},
		{"https", "175.41.174.100", "8443", "443", "https://175.41.174.100:8443"},
		{"http", "175.41.174.100", "8080", "80", "http://175.41.174.100:8080"},
		{"https", "2001:db8::1", "443", "443", "https://[2001:db8::1]"},
		{"https", "2001:db8::1", "8443", "443", "https://[2001:db8::1]:8443"},
	} {
		if got := descriptorBase(tc.scheme, tc.host, tc.port, tc.def); got != tc.want {
			t.Errorf("descriptorBase(%q,%q,%q,%q) = %q, want %q", tc.scheme, tc.host, tc.port, tc.def, got, tc.want)
		}
	}
}
