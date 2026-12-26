package checkservice

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type XrokOptions struct {
	Binary         string
	Config         string
	CAFile         string
	StartupTimeout time.Duration
	// PlainPortLo/PlainPortHi, when both > 0, request the signed PLAINTEXT leg: after the
	// HTTPS tunnel is ready, StartXrok also opens an xrok RAW-TCP passthrough to the same
	// local signed service, choosing a public remote port in [lo,hi] (the xrok server
	// restricts the allowed range). The result is Tunnel.PlainDescriptor (an http://…#pubkey
	// descriptor). Zero disables the plaintext leg (HTTPS-only owned checks).
	PlainPortLo int
	PlainPortHi int
}

type Tunnel struct {
	Descriptor string
	// PlainDescriptor is the http://host:port<path>#pubkey descriptor of the raw-TCP plaintext
	// leg (same signing key as Descriptor), or "" if the plaintext leg was not requested or
	// could not be established. The caller decides whether that is fatal.
	PlainDescriptor string
	CAFile          string
	done            chan struct{}
	closeOnce       sync.Once
	cancel          context.CancelFunc
	server          *http.Server
	service         *Service
	dir             string
	err             error
	plainStop       func()
}

func (t *Tunnel) Done() <-chan struct{} { return t.done }
func (t *Tunnel) Err() error            { <-t.done; return t.err }
func (t *Tunnel) Close() {
	t.closeOnce.Do(func() {
		t.cancel()
		_ = t.server.Close()
		t.service.Close()
		if t.plainStop != nil {
			t.plainStop()
		}
		<-t.done
		_ = os.RemoveAll(t.dir)
	})
}

// isolatedProfile preserves connection/authentication settings, but never starts
// unrelated forwards, reuses a fixed identity, or writes into the user's logs. It also
// returns the profile's server host, used to construct the raw-TCP plaintext endpoint
// (the tcp passthrough is published at the server host, with no random subdomain).
func isolatedProfile(path string) ([]byte, string, string, error) {
	if path == "" {
		path = os.Getenv("XROK_CONFIG")
	}
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, "", "", err
		}
		path = filepath.Join(home, ".xrok", "config.yaml")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", "", fmt.Errorf("read configured xrok profile: %w", err)
	}
	defer f.Close()
	b, err := readBounded(f, 1<<20)
	if err != nil {
		return nil, "", "", err
	}
	var profile map[string]any
	if err := yaml.Unmarshal(b, &profile); err != nil {
		return nil, "", "", fmt.Errorf("invalid xrok YAML profile")
	}
	serverHost, ok := profile["server"].(string)
	if !ok || serverHost == "" {
		return nil, "", "", fmt.Errorf("xrok profile requires server")
	}
	serverHost = strings.TrimSpace(serverHost)
	connection := make(map[string]any)
	for _, k := range []string{"version", "server", "server_port", "token", "tls", "transport", "connection_type", "headers", "compress", "reconnect", "http_proxy", "connect_timeout", "proxy_session", "proxy_session_header", "proxy_ca_cert", "client_cert", "client_key", "ca_cert", "insecure"} {
		if v, ok := profile[k]; ok {
			connection[k] = v
		}
	}
	profile = connection
	// P2P can change the data path and cause unrelated STUN/TURN traffic. This
	// service deliberately uses the existing server tunnel transport instead.
	delete(profile, "p2p")
	profile["quiet"] = false
	for _, k := range []string{"client_cert", "client_key", "ca_cert", "proxy_ca_cert"} {
		if s, ok := profile[k].(string); ok && s != "" {
			p, err := filepath.Abs(s)
			if err != nil {
				return nil, "", "", err
			}
			profile[k] = p
		}
	}
	ca, _ := profile["ca_cert"].(string)
	out, err := yaml.Marshal(profile)
	return out, ca, serverHost, err
}

var ansi = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)

// xrok currently announces the server-assigned URL in its CLI output. Parse
// only our random tunnel's announcement and discard all other output, including
// debug/auth details. Never reconstruct an address from a configured domain.
type announcement struct {
	mu      sync.Mutex
	pending string
	name    string
	urls    chan string
}

func (a *announcement) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending += string(p)
	for {
		line, rest, ok := strings.Cut(a.pending, "\n")
		if !ok {
			break
		}
		a.pending = rest
		f := strings.Fields(ansi.ReplaceAllString(line, ""))
		for i := 0; i+4 < len(f); i++ {
			if f[i] == "Tunnel" && f[i+1] == a.name && f[i+2] == "available" && f[i+3] == "at" {
				u, err := url.Parse(f[i+4])
				if err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Path == "" || u.Path == "/") {
					select {
					case a.urls <- u.String():
					default:
					}
				}
			}
		}
	}
	if len(a.pending) > 8192 {
		a.pending = ""
	}
	return len(p), nil
}

// StartXrok owns only its child process and an ephemeral loopback listener. It
// does not modify xrok, the source profile, server config, DNS, or public ports.
func StartXrok(ctx context.Context, opts XrokOptions) (*Tunnel, error) {
	profile, ca, serverHost, err := isolatedProfile(opts.Config)
	if err != nil {
		return nil, err
	}
	if opts.CAFile != "" {
		ca = opts.CAFile
	}
	if ca != "" {
		ca, err = filepath.Abs(ca)
		if err != nil {
			return nil, err
		}
	}
	bin := opts.Binary
	if bin == "" {
		bin = "xrok"
	}
	bin, err = exec.LookPath(bin)
	if err != nil {
		return nil, fmt.Errorf("find installed xrok: %w", err)
	}
	bin, err = filepath.Abs(bin)
	if err != nil {
		return nil, err
	}
	s, err := New()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "proxymachine-check-xrok-")
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, "client.yaml"), profile, 0600); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return nil, err
	}
	procCtx, cancel := context.WithCancel(ctx)
	t := &Tunnel{CAFile: ca, done: make(chan struct{}), cancel: cancel, service: s, dir: dir}
	t.server = &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	name := "pmcheck-" + strings.TrimPrefix(s.path, "/")[:16]
	output := &announcement{name: name, urls: make(chan string, 1)}
	cmd := exec.CommandContext(procCtx, bin, "client", "--config", filepath.Join(dir, "client.yaml"), "--tunnel", name+":"+ln.Addr().String())
	cmd.Dir = dir
	cmd.Stdout = output
	cmd.Stderr = output
	cmd.WaitDelay = 3 * time.Second
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	if err = cmd.Start(); err != nil {
		cancel()
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("start xrok: %w", err)
	}
	go func() {
		t.err = cmd.Wait()
		if t.err == nil {
			t.err = fmt.Errorf("xrok exited")
		}
		close(t.done)
	}()
	go func() {
		if err := t.server.Serve(ln); err != nil && err != http.ErrServerClosed {
			cancel()
		}
	}()
	wait := opts.StartupTimeout
	if wait <= 0 {
		wait = 60 * time.Second
	}
	startup, stop := context.WithTimeout(ctx, wait)
	defer stop()
	var base string
	select {
	case base = <-output.urls:
	case <-t.done:
		t.Close()
		return nil, fmt.Errorf("xrok exited before announcing a tunnel URL: %w", t.Err())
	case <-startup.Done():
		t.Close()
		return nil, fmt.Errorf("waiting for xrok tunnel announcement: %w", startup.Err())
	}
	t.Descriptor = s.Descriptor(base)
	c, err := NewClient(t.Descriptor, ca, 5*time.Second)
	if err != nil {
		t.Close()
		return nil, err
	}
	for {
		if _, err = c.Probe(startup, "", 0, false); err == nil {
			go func() {
				for {
					select {
					case <-procCtx.Done():
						return
					case next := <-output.urls:
						if next != base {
							cancel()
							return
						}
					}
				}
			}()
			// Optional signed PLAINTEXT leg via an xrok RAW-TCP passthrough to the SAME local
			// signed service. On failure the HTTPS leg still works and PlainDescriptor stays "";
			// the caller decides whether a disarmed honeypot gate is fatal or a warning.
			if opts.PlainPortLo > 0 && opts.PlainPortHi >= opts.PlainPortLo {
				profilePath := filepath.Join(dir, "client.yaml")
				if desc, stop, perr := startPlaintextTCP(procCtx, bin, profilePath, ln.Addr().String(), serverHost, s, t.Descriptor, ca, opts.PlainPortLo, opts.PlainPortHi); perr == nil {
					t.PlainDescriptor = desc
					t.plainStop = stop
				}
			}
			return t, nil
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-startup.Done():
			timer.Stop()
			t.Close()
			return nil, fmt.Errorf("xrok check service did not become ready (TLS, signing key and origin metadata required): %w", startup.Err())
		case <-t.done:
			timer.Stop()
			t.Close()
			return nil, fmt.Errorf("xrok exited during readiness check: %w", t.Err())
		case <-timer.C:
		}
	}
}

// selectPlainPort tries each port in [lo,hi], returning the first for which attempt succeeds.
// attempt returns nil on success, or an error (e.g. the xrok server rejected the port as taken
// or out of its allowed range) to move on. Exhausting the range is an error — never a silent
// no-op — so the caller can refuse to run with a disarmed gate. Pure control flow: unit-tested
// with a mock attempt, no process involved.
func selectPlainPort(lo, hi int, attempt func(port int) error) (int, error) {
	if lo <= 0 || hi < lo {
		return 0, fmt.Errorf("invalid plaintext port range %d-%d", lo, hi)
	}
	var lastErr error
	for port := lo; port <= hi; port++ {
		if err := attempt(port); err == nil {
			return port, nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("empty range")
	}
	return 0, fmt.Errorf("no plaintext port available in range %d-%d: %w", lo, hi, lastErr)
}

// rejectionWatch scans an xrok tcp child's output for a registration rejection (port taken or
// outside the server's allowed range) so a bad port is abandoned immediately instead of
// waiting out the readiness deadline.
type rejectionWatch struct {
	mu  sync.Mutex
	buf []byte
	bad bool
}

func (r *rejectionWatch) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	if len(r.buf) > 8192 {
		r.buf = r.buf[len(r.buf)-8192:]
	}
	s := strings.ToLower(string(r.buf))
	for _, marker := range []string{"rejected", "outside allowed range", "already taken", "already in use", "403"} {
		if strings.Contains(s, marker) {
			r.bad = true
		}
	}
	return len(p), nil
}

func (r *rejectionWatch) rejected() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bad
}

// startPlaintextTCP opens an xrok RAW-TCP passthrough (`xrok tcp 127.0.0.1:<lnPort> <port>`)
// from a public remote port in [lo,hi] to the SAME local signed service (lnAddr), so the
// signed /probe is reachable over PLAINTEXT http. xrok tcp is not HTTP-aware (no X-Real-IP),
// which the service tolerates — honeypot detection relies on the Ed25519 signature. The public
// endpoint is deterministic — http://<serverHost>:<port> (no random subdomain, unlike the https
// tunnel) — so the plaintext descriptor is constructed, then confirmed by probing it directly
// until a valid signed Observation returns. The child inherits the isolated profile via
// XROK_CONFIG. Returns the http://…#pubkey descriptor and a stop func that tears down the child.
func startPlaintextTCP(ctx context.Context, bin, profilePath, lnAddr, serverHost string, s *Service, httpsDescriptor, ca string, lo, hi int) (string, func(), error) {
	var chosenCancel context.CancelFunc
	var chosenDone chan struct{}
	port, err := selectPlainPort(lo, hi, func(port int) error {
		pctx, pcancel := context.WithCancel(ctx)
		rw := &rejectionWatch{}
		cmd := exec.CommandContext(pctx, bin, "tcp", lnAddr, strconv.Itoa(port))
		cmd.Env = append(os.Environ(), "XROK_CONFIG="+profilePath)
		cmd.Dir = filepath.Dir(profilePath)
		cmd.Stdout = rw
		cmd.Stderr = rw
		cmd.WaitDelay = 3 * time.Second
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		if err := cmd.Start(); err != nil {
			pcancel()
			return err
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()

		desc := s.Descriptor("http://" + net.JoinHostPort(serverHost, strconv.Itoa(port)))
		rc, err := NewClient(httpsDescriptor, ca, 5*time.Second)
		if err != nil {
			pcancel()
			<-done
			return err
		}
		if err := rc.SetPlaintextDescriptor(desc); err != nil {
			pcancel()
			<-done
			return err
		}
		deadline := time.Now().Add(8 * time.Second)
		for {
			if ctx.Err() != nil {
				pcancel()
				<-done
				return ctx.Err()
			}
			select {
			case <-done:
				pcancel()
				return fmt.Errorf("xrok tcp child exited before plaintext endpoint ready on port %d (registration likely rejected)", port)
			default:
			}
			if rw.rejected() {
				pcancel()
				<-done
				return fmt.Errorf("xrok rejected plaintext port %d", port)
			}
			probeCtx, probeCancel := context.WithTimeout(ctx, 2*time.Second)
			_, probeErr := rc.ProbePlaintext(probeCtx, "", 0)
			probeCancel()
			if probeErr == nil {
				chosenCancel = pcancel
				chosenDone = done
				return nil
			}
			if time.Now().After(deadline) {
				pcancel()
				<-done
				return fmt.Errorf("plaintext endpoint not ready on port %d: %w", port, probeErr)
			}
			select {
			case <-done:
				pcancel()
				return fmt.Errorf("xrok tcp child exited on port %d", port)
			case <-time.After(250 * time.Millisecond):
			case <-ctx.Done():
				pcancel()
				<-done
				return ctx.Err()
			}
		}
	})
	if err != nil {
		return "", nil, err
	}
	descriptor := s.Descriptor("http://" + net.JoinHostPort(serverHost, strconv.Itoa(port)))
	stop := func() {
		if chosenCancel != nil {
			chosenCancel()
			<-chosenDone
		}
	}
	return descriptor, stop, nil
}
