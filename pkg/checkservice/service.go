// Package checkservice provides signed, bounded proxy checks behind an existing
// xrok HTTPS tunnel. The service never fetches URLs supplied by visitors.
package checkservice

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const maxBody = 64 << 10

type Observation struct {
	Version  int               `json:"version"`
	Nonce    string            `json:"nonce"`
	Origin   string            `json:"origin"`
	Headers  map[string]string `json:"headers"`
	Method   string            `json:"method"`
	Received int               `json:"received"`
	SHA256   string            `json:"sha256"`
}

type envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type Service struct {
	key         ed25519.PrivateKey
	path        string
	mu          sync.Mutex
	closed      bool
	connections map[*websocket.Conn]struct{}
	slots       chan struct{}
}

func New() (*Service, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	path := make([]byte, 16)
	if _, err := rand.Read(path); err != nil {
		return nil, err
	}
	return &Service{key: key, path: "/" + hex.EncodeToString(path), connections: make(map[*websocket.Conn]struct{}), slots: make(chan struct{}, 128)}, nil
}

// NewFromKeyFile loads the Ed25519 signing key from file — generating and saving a new one
// (0600) if the file does not exist — and derives a STABLE service path from it. This is used
// by the direct public-listen check-service mode so that restarts keep the SAME descriptor
// (same host/port, same path, same pubkey) and a pinned checker config stays valid. The path is
// derived from the private seed (not the public key), so it is not computable from the
// published descriptor alone.
func NewFromKeyFile(file string) (*Service, error) {
	if strings.TrimSpace(file) == "" {
		return nil, fmt.Errorf("signing key file path is required")
	}
	key, err := loadOrCreateKey(file)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(key.Seed())
	return &Service{key: key, path: "/" + hex.EncodeToString(sum[:16]), connections: make(map[*websocket.Conn]struct{}), slots: make(chan struct{}, 128)}, nil
}

// loadOrCreateKey reads a base64-encoded 64-byte Ed25519 private key from file, or generates
// and persists one (0600) if the file is absent.
func loadOrCreateKey(file string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(file)
	if err == nil {
		dec, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if derr != nil || len(dec) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid signing key file %s (want base64 of a 64-byte ed25519 private key)", file)
		}
		return ed25519.PrivateKey(dec), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read signing key file: %w", err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0600); err != nil {
		return nil, fmt.Errorf("write signing key file: %w", err)
	}
	return key, nil
}

// Close also closes upgraded connections, which http.Server.Shutdown cannot.
func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for c := range s.connections {
		_ = c.Close()
	}
}

// Descriptor pins the service signing key. Its fragment never travels in HTTP.
func (s *Service) Descriptor(base string) string {
	return strings.TrimRight(base, "/") + s.path + "#" + base64.RawURLEncoding.EncodeToString(s.key.Public().(ed25519.PublicKey))
}

func (s *Service) signed(o Observation) envelope {
	payload, _ := json.Marshal(o)
	return envelope{payload, ed25519.Sign(s.key, payload)}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "busy", 503)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != s.path+"/probe" && r.URL.Path != s.path+"/ws" {
		http.NotFound(w, r)
		return
	}
	nonce := r.URL.Query().Get("nonce")
	if len(nonce) != 32 {
		http.Error(w, "invalid nonce", 400)
		return
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		http.Error(w, "invalid nonce", 400)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	// The HTTP-aware xrok tunnel replaces X-Real-IP with its socket peer (the visitor's
	// true egress). The plaintext honeypot leg instead reaches this same service over an
	// xrok RAW-TCP passthrough, which is NOT HTTP-aware and injects no X-Real-IP. Both are
	// served: trust/integrity comes from the Ed25519 signature over the fresh nonce, not from
	// X-Real-IP, so a missing origin header no longer fails closed — it selects raw-TCP mode.
	origin := strings.TrimSpace(r.Header.Get("X-Real-IP"))
	xrokFronted := net.ParseIP(origin) != nil
	headers := make(map[string]string)
	for _, name := range []string{"Via", "Forwarded", "Client-IP", "X-Client-IP", "X-Forwarded"} {
		if v := strings.Join(r.Header.Values(name), ", "); v != "" {
			headers[name] = v
		}
	}
	xff := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if xrokFronted {
		// Remove only xrok's appended peer (the last XFF element), retaining a proxy's chain.
		parts := strings.Split(xff, ",")
		if len(parts) > 0 && strings.TrimSpace(parts[len(parts)-1]) == origin {
			if v := strings.TrimSpace(strings.Join(parts[:len(parts)-1], ",")); v != "" {
				headers["X-Forwarded-For"] = v
			}
		}
	} else {
		// Raw-TCP passthrough (plaintext honeypot leg): no xrok-appended peer, so record the
		// proxy's forwarding chain verbatim (drives anonymity/leak classification). The real
		// egress is unobservable over raw TCP, so use the loopback socket peer as a
		// syntactically-valid Origin placeholder; honeypot detection needs only the signature.
		if v := strings.TrimSpace(xff); v != "" {
			headers["X-Forwarded-For"] = v
		}
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && net.ParseIP(host) != nil {
			origin = host
		} else if ip := strings.TrimSpace(r.RemoteAddr); net.ParseIP(ip) != nil {
			origin = ip
		} else {
			origin = "127.0.0.1"
		}
	}
	o := Observation{Version: 1, Nonce: nonce, Origin: origin, Headers: headers, Method: r.Method}
	var body []byte
	if r.URL.Path == s.path+"/ws" {
		if !websocket.IsWebSocketUpgrade(r) {
			http.Error(w, "upgrade required", 400)
			return
		}
		u := websocket.Upgrader{ReadBufferSize: 1024, WriteBufferSize: 1024}
		conn, err := u.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		s.connections[conn] = struct{}{}
		s.mu.Unlock()
		defer func() { s.mu.Lock(); delete(s.connections, conn); s.mu.Unlock() }()
		conn.SetReadLimit(maxBody)
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		kind, payload, err := conn.ReadMessage()
		if err != nil || kind != websocket.BinaryMessage {
			return
		}
		body = payload
		o.Method = "WEBSOCKET"
		o.Received = len(body)
		sum := sha256.Sum256(body)
		o.SHA256 = hex.EncodeToString(sum[:])
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_ = conn.WriteJSON(s.signed(o))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	var err error
	body, err = readBounded(r.Body, maxBody)
	if err != nil {
		http.Error(w, "body too large or incomplete", 413)
		return
	}
	o.Received = len(body)
	sum := sha256.Sum256(body)
	o.SHA256 = hex.EncodeToString(sum[:])
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.signed(o))
}

func (o Observation) VerifyBody(method string, body []byte) error {
	sum := sha256.Sum256(body)
	if o.Version != 1 || o.Method != method || o.Received != len(body) || o.SHA256 != hex.EncodeToString(sum[:]) || net.ParseIP(o.Origin) == nil {
		return fmt.Errorf("invalid signed observation")
	}
	return nil
}
