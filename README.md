# proxy-machine (Go)

A single-binary proxy machine: harvest proxy candidates by port-scanning, **validate**
them by proxying through each (origin ≠ self-IP), **store** survivors in SQLite, and
**serve** them via an HTTP API, a rotating HTTP/HTTPS relay (CONNECT tunneling), and a
client-facing SOCKS5 listener.

## Pipeline

```
scan (port scanner) ──► _scan_results ──┐
                                        ▼
public proxy lists ───────────►  checker (background loop)
stored proxies (recheck) ─────►   • validate: GET httpbin.org/ip through each proxy,
                                    keep only those whose origin (every comma component)
                                    ≠ our self-IP  (anonymous + working)
                                  • persist survivors → per-type tables (http/https/socks4/socks5)
                                  • prune proxies that no longer validate
                                  • consume _scan_results
                                        │
          ┌───────────────────────┼───────────────────────────┐
          ▼                       ▼                           ▼
  API (:8000)          HTTP/HTTPS relay (:3333)      SOCKS5 listener (:1080)
  GET /proxy/{type}    forwards HTTP + tunnels        clients dial socks5://;
  ?time=&minutes=      HTTPS (CONNECT) through a      tunnels through the same
  from per-type        rotating, health-ranked        rotating upstreams. All
  tables               validated upstream (dialed     three loopback by default.
                       http/https/socks4/socks5); bounded
                       failover + circuit breaker.
```

## Build & run

```sh
go build -o proxymachine .

# Service (checker loop + API + HTTP/HTTPS relay + SOCKS5 listener):
./proxymachine --dbPath data.db

# Use it — every request egresses through a rotating validated upstream:
curl -x http://127.0.0.1:3333 http://httpbin.org/ip        # HTTP via relay
curl -x http://127.0.0.1:3333 https://httpbin.org/ip       # HTTPS via relay (CONNECT)
curl --socks5-hostname 127.0.0.1:1080 https://httpbin.org/ip  # via SOCKS5 listener

# One-shot port scan → _scan_results (the checker validates them next cycle):
./proxymachine scan -cidr 192.0.2.0/24 -port 8080,3128 --dbPath data.db

# Expand the pool from what you already have: derive candidates from known proxies
# (sequential IPs, adjacent ports) and validate them, storing net-new ones directly:
./proxymachine discover --dbPath data.db -workers 100

# Measure any candidate-generation strategy: pipe ip:port lines in, read "stored Y (Z net-new)":
printf '1.2.3.4:8080\n1.2.3.5:8080\n' | ./proxymachine validate --dbPath data.db
```

The scan probes each `ip:port` **through the validated pool, anonymously** — it rotates over
the stored **socks5 / socks4 / http** proxies, speaking each one's protocol (SOCKS5 CONNECT,
SOCKS4 CONNECT, or HTTP `CONNECT`; an open port is a granted CONNECT / `2xx`). socks5 is the
most numerous and reliably tunnels arbitrary ports; http contributes those that allow
arbitrary CONNECT. When the pool is empty (a fresh install) it falls back to a **direct** TCP
probe so it can bootstrap. IPv6 CIDRs are rejected; expansion is streamed and capped
(`-maxHosts`, default 1,048,576) so a wide range can't OOM.

**Discovery** turns the pool into its own seed list. Providers allocate proxies in blocks —
contiguous IPs and contiguous port ranges on a host — but public lists capture only a slice, so
the neighbors are unharvested. Each `discover` pass samples the known pool (`-discoverExpandSample`)
and expands it three ways, then validates every candidate as **every** type (http/socks4/socks5),
storing survivors immediately and attributing net-new ones:

- **sequential-IP** — the same port on adjacent IPs (ip ± `-discoverSeqSpan`)
- **port-window** — adjacent ports on the same host (port ± `-discoverPortWindow`)
- **common-port** — a curated set of frequent proxy ports on each known host

After the initial expansion, up to `-discoverAdaptiveRounds` follow-up rounds widen aggressively
around each freshly-found proxy to grab the rest of its block, and `-discoverGapFill` sweeps the
full port range of the densest port-farm hosts to catch proxies in the gaps between clusters.
These are validate-only (no port scan) and in testing found net-new proxies at **hundreds of
times** the rate of a blind neighbor scan. `-discoverScan` additionally runs the old (expensive,
low-yield) /24 neighbor port-scan through the pool. Run one-shot (`discover`) or as a continuous
background job (`--discover`; `--discoverInterval 0` loops pass after pass). The `validate`
subcommand (reads `ip:port` from stdin) is the instrument used to measure a strategy's yield.

## Owned checks through an existing xrok setup

The optional owned-check mode runs a small loopback HTTP service behind the installed
`xrok` client. It discovers the public HTTPS URL from xrok's tunnel announcement,
including its server-assigned domain and port. No xrok code, server configuration,
DNS records, or public listeners need changing.

On a machine where xrok is already installed and configured:

```sh
./proxymachine --dbPath owned-checks.db --checkViaXrok --geo=false

# Also require a 64 KiB POST integrity check and a WebSocket exchange:
./proxymachine --dbPath owned-checks.db --checkViaXrok --checkServiceDeep --geo=false

# The signed plaintext honeypot/anonymity gate is ON by default. With --checkViaXrok the
# plaintext endpoint is published automatically via an xrok raw-TCP passthrough on a public
# port in --checkPlainPortRange (default 9000-9019); no extra setup. Turn it off for
# HTTPS-only owned checks:
./proxymachine --dbPath owned-checks.db --checkViaXrok --checkSignedHoneypot=false --geo=false

# Narrow (or change) the public port range the raw-TCP plaintext leg may use:
./proxymachine --dbPath owned-checks.db --checkViaXrok --checkPlainPortRange 9000-9009 --geo=false
```

ProxyMachine resolves `xrok` on PATH and reads `$XROK_CONFIG`, otherwise
`~/.xrok/config.yaml`. Override these with `--xrokBinary` and `--xrokConfig`.
It creates a temporary, owner-only copy of the connection settings, excluding
existing tunnel/UDP/SOCKS/reverse forwards, fixed client identity, P2P settings and
log destinations. The source profile and other xrok processes are untouched.
Startup waits up to 60 seconds for the announced route to pass a signed readiness
check. The source profile must support a separate client and a named HTTPS tunnel.
The helper follows xrok's existing `Tunnel NAME available at URL` CLI announcement;
an incompatible CLI fails startup instead of guessing a URL.

The check service can also run on a different machine. For example, leave the
configured xrok client on a Mac and the proxy checker on Kali:

```sh
# Mac: keep this command running. stdout prints the HTTPS descriptor on line 1, and — when
# the honeypot gate is on (default) and the raw-TCP leg comes up — the plaintext (http)
# descriptor on line 2.
./proxymachine check-service

# Kali: quote each complete descriptor, including its #public-key fragment.
./proxymachine --dbPath owned-checks.db \
  --checkServiceURL 'PASTE_HTTPS_DESCRIPTOR_LINE1' \
  --checkServicePlainURL 'PASTE_PLAINTEXT_DESCRIPTOR_LINE2' --geo=false
# The same flags work with `validate` and `discover`. If you omit --checkServicePlainURL,
# the honeypot gate stays DISARMED (HTTPS-only), unless you pass --checkSignedHoneypot
# explicitly, which then fails fast rather than silently running without the gate.
```

Use `--checkServiceCA path/to/ca.pem` for a private endpoint CA. Managed mode inherits
the xrok profile's `ca_cert` unless overridden; a remote checker needs its own copy
of the appropriate CA bundle. TLS verification is mandatory for both the endpoint
and HTTPS-to-proxy hop. A self-signed public HTTPS proxy is therefore rejected unless
its issuer is trusted. There is no insecure verification flag in this mode.

#### Direct public-listen mode (neutral box, no xrok)

To host the owned signed service on a neutral public box (so checked proxies relay to a
generic public IP, not through an xrok tunnel), give `check-service` BOTH listen addresses.
xrok is then skipped and the SAME signed service is served on a TLS listener and a plaintext
HTTP listener (the honeypot plaintext leg). The signing key is persisted so restarts keep the
same descriptors.

```sh
# Neutral box (public IP 175.41.174.100, 80/443 open). Supply a cert whose SAN includes the
# advertise IP. stdout prints the HTTPS descriptor (line 1) and the plaintext descriptor
# (line 2); they share one pubkey and path, differing only in scheme/port.
./proxymachine check-service \
  --listenHTTPS :443 --listenHTTP :80 \
  --advertiseHost 175.41.174.100 \
  --tlsCert /etc/pm/cert.pem --tlsKey /etc/pm/key.pem \
  --signingKeyFile /etc/pm/signing.key

# Checker box: pin the self-signed CA (its cert carries an IP SAN for the advertise IP) and
# paste both descriptors. No InsecureSkipVerify — bare-IP verification uses the IP SAN.
./proxymachine --dbPath owned-checks.db \
  --checkServiceURL 'https://175.41.174.100/<path>#<pubkey>' \
  --checkServicePlainURL 'http://175.41.174.100/<path>#<pubkey>' \
  --checkServiceCA /etc/pm/ca.pem --checkSignedHoneypot --geo=false
```

Both `--listenHTTPS` and `--listenHTTP` are required together; `--advertiseHost`, `--tlsCert`,
`--tlsKey` and `--signingKeyFile` are required in this mode. The `:443`/`:80` ports are omitted
from the printed descriptors (any non-default port is kept). SIGTERM/SIGINT gracefully closes
both listeners.

Each request uses a fresh nonce. The service signs its observed origin, received
payload digest and request metadata with Ed25519; the descriptor pins its public key.
GET is always required; `--checkServiceDeep` additionally requires POST and WebSocket
through the same proxy address. All operations share the configured `--timeout`;
`--connectTimeout` bounds proxy establishment. HTTP CONNECT, TLS-to-proxy CONNECT,
SOCKS4/4a and SOCKS5 are supported. Candidate traffic never falls back to a direct
connection. Redirects, stale responses, incorrect signatures and body digests fail.

Self-IP, candidate checks and integrity checks use only the owned service, with no
public IP-echo or canary fallback, even if `honeypotCheck` is enabled. Public proxy-list
harvesting and optional geo enrichment retain their existing behavior; `--geo=false`
disables geo lookups. Direct signed endpoint health checks bypass environment proxy
variables. Endpoint outages suspend validation and do not advance recheck failure
streaks or refresh a proxy's validation timestamp. An interrupted owned-check cycle
also retains scanner candidates and skips age-based retention. Managed mode exits if its xrok
child exits; ordinary reconnects to the same URL are handled by xrok. A changed
announced URL requires restarting the managed checker. Stopping the command cleans
up only its own child, listener and temporary profile. Restarting `check-service`
generates a new signing key and descriptor; update remote checkers accordingly.

Validation in this mode proves compatibility with **this endpoint and port**. It
does not prove reachability of every other destination. Use a separate database
when comparing against the default public checker: repeated failures against the
owned target can prune proxies that work for other ports. `/stats` reports
`validation_mode: "owned"` or `"public"`.

Over the HTTP-aware HTTPS tunnel the service trusts xrok's loopback-delivered `X-Real-IP`
as the visitor peer, retains any earlier X-Forwarded-For chain for leak detection, and
removes the metadata xrok added. Over the raw-TCP plaintext leg xrok is not HTTP-aware and
injects no `X-Real-IP`; the service tolerates that (trust comes from the Ed25519 signature
over the nonce, not from origin metadata), records the proxy's forwarding chain verbatim,
and uses the socket peer as the Origin placeholder. SOCKS5 UDP ASSOCIATE continues to obey
`--udpMode` independently of the TCP checker.

### Signed plaintext honeypot gate and permanent quarantine

Relaying TLS faithfully is not enough: certain malicious exits (observed on some Tor
exit nodes) pass the HTTPS/443 leg but **substitute content for plaintext HTTP** — e.g.
echoing a `$_SERVER` dump — which poisons plaintext fetches and defeats a fixed public
canary. `--checkSignedHoneypot` (default **on** whenever an owned service is configured)
closes this by additionally probing each candidate over **plaintext HTTP through the
proxy** against the same Ed25519-signed service. The correct answer is a signature over a
fresh nonce, which a content-substituting exit cannot forge:

- A validly-signed fresh Observation ⇒ the proxy relayed plaintext faithfully. Its
  anonymity tier (elite / anonymous / transparent) is now classified from THAT plaintext
  Observation's forwarding headers — authoritative, unlike the encrypted-only path.
- An HTTP 200 whose body is not a validly-signed fresh Observation (substituted/reflected
  body, bad/missing signature, nonce/digest mismatch) ⇒ **honeypot** ⇒ **permanent
  quarantine**.
- A transparent proxy that leaks the checker's egress IP (in the Observation origin or a
  revealing header) ⇒ **plain reject** (`ok=false`), **not** quarantine. It relayed plaintext
  faithfully, so it is not a honeypot — it is simply not served this cycle and stays **re-check
  eligible** like any ordinary validation failure. Only genuine tamper/substitution quarantines.
- Any other plaintext failure (the proxy cannot carry plaintext to the service) is
  *inconclusive*: integrity is not positively confirmed, so the proxy is **not served**,
  but it is not quarantined.

The signed plaintext leg runs **even when the HTTPS liveness leg fails** (once per proxy):
crude echo-honeypots often cannot relay TLS at all, so a tamper check gated behind HTTPS
would miss them. If the HTTPS leg fails but the plaintext leg returns an unsigned echo ⇒
still **tamper ⇒ permanent quarantine**; if the plaintext leg is faithful ⇒ not a honeypot
(the proxy is still **not served**, because serving requires the HTTPS leg to pass, and stays
re-check eligible); if both legs are inconclusive ⇒ not served, not quarantined.

A quarantined proxy is excluded from every API/relay response
(`GetProxiesByType`/`GetProxyRows`), refused by the store path, and never re-tested or
re-added by harvesting/discovery. Quarantine is **forever** — no TTL, never pruned by
retention. It is also **non-deleting**: the live row is left physically in place and merely
shadowed at read time by the `_quarantine` table (which persists across restarts), so no
proxy row is ever deleted by the quarantine path.

The plaintext leg reaches the SAME signed service over an **xrok raw-TCP passthrough** — not
the HTTPS tunnel. With `--checkViaXrok` it is set up automatically: after the HTTPS tunnel is
ready, ProxyMachine opens `xrok tcp` to the same local listener on a public port taken from
`--checkPlainPortRange` (default `9000-9019`), trying ports until one is accepted, and builds
the plaintext descriptor as `http://<xrok-server-host>:<port><path>#<same-pubkey>`. For the
split `check-service`/`--checkServiceURL` deployment, pass the printed plaintext descriptor via
`--checkServicePlainURL`. If the plaintext leg cannot be established (whole range busy/denied,
or no `--checkServicePlainURL` supplied): when `--checkSignedHoneypot` was set **explicitly**,
startup **fails** (never silently starving the pool); when it is on by **default**, the gate is
**disarmed** with a warning and checks fall back to HTTPS-only (accepted proxies keep an
**unknown** anonymity tier). This gate does not test UDP, ICMP or QUIC.

## Stable proxy routes and diagnostics

The default `--selectionPolicy rotate` retains rotating exits. For long-lived clients,
use `--selectionPolicy stable` to reuse a healthy route to each destination. SOCKS5
clients share a pin per destination; HTTP clients can supply an explicit session marker:

```sh
./proxymachine --selectionPolicy stable --stickyHeader X-Proxy-Session
curl -x http://127.0.0.1:3333 --proxy-header 'X-Proxy-Session: example-session' https://your-controlled-endpoint.example/
```

An explicit HTTP session pin applies across requests and CONNECT connections. The
configured affinity header is relay-local and is removed before forwarding. All client
connections belonging to a session should use the same marker, including registration,
control, and data connections. `stickyTTL` sets the sliding idle lifetime. Existing TCP
streams cannot migrate to another upstream; failover applies to new connection attempts.
Stable selection requires `chainLength=1`.

Stable mode prefers recent successful destination observations. Unknown routes remain
eligible for bounded discovery when no compatible route is known; recent failures are
tried last. Pins are checked against the entire current candidate set, not just the retry
window. A refusal to CONNECT to one host/port does not globally mark that proxy dead.
An established CONNECT tunnel proves byte-stream access only, not target TLS or origin
application success. Real origin HTTP responses, including 403, are forwarded unchanged.

`GET /capabilities` exposes upstream, destination host/port, operation, stage, status,
latency, and observation/expiry timestamps. This process-local cache holds at most 4096
entries; successes expire after five minutes and failures after 30 seconds. It is not
persisted across restarts. Session pins are also bounded to 4096 entries. `/upstreams`
continues to describe global transport health. Stage failure counters are exposed by
`/metrics` with a finite `stage` label vocabulary, never destination labels. These API
endpoints can reveal destinations; retain the default loopback binding or provide
appropriate access control around a wider bind.

Use an explicit bounded probe for end-to-end target TLS and response integrity:

```sh
./proxymachine probe --proxy http://127.0.0.1:3333 \
  --url https://your-controlled-endpoint.example/canary \
  --sha256 EXPECTED_64_CHARACTER_HEX_DIGEST --timeout 15s
```

The probe prints JSON and exits nonzero on failure. It uses the specified proxy without
a direct fallback, verifies target TLS, rejects redirects, and limits the response to
1 MiB. A digest is optional; `body_verified` is true only when the supplied digest matches.
The total probe budget is capped at 30 seconds. It reports a fresh observation rather
than modifying the running service cache. HTTP,
HTTPS-to-proxy, SOCKS4a (`socks4`/`socks4a`), and SOCKS5 (`socks5`/`socks5h`, proxy DNS)
upstream URLs must include an explicit port. As with
the existing relay, HTTPS-to-proxy accepts untrusted proxy-hop certificates; target TLS
inside the tunnel is still verified.

## Freshness and protocol behavior

Stored upstream rechecks run independently of public-list harvesting, so a blocked list
fetch or a large harvest does not stop freshness updates. Background validation shares
one `workers` budget with discovery streams. About one fifth of its slots (at least one)
are reserved for rechecks; with one worker, a due recheck gets the next free slot after
an in-progress check. `maxCandidates` bounds new candidates admitted per harvest cycle
(default 10000, minimum 4, or 0 to disable the cap). The public lists are visited circularly
across cycles. Scan results omitted by the cap are retained for another cycle.
`/stats` exposes pending dispatch counts, the last recheck scheduling lag, and the oldest
stored validation age. These indicate backlog and freshness rather than promising a
recheck deadline under every pool size or network condition.

The HTTP relay supports plaintext WebSocket Upgrade as well as WebSocket carried inside
CONNECT/SOCKS tunnels. A successful upgrade outlives the establishment budget. Idle
streams are closed after five minutes without activity in either direction, and service
shutdown closes upgraded and CONNECT streams. Origin redirects are forwarded to the
client instead of being followed inside the relay.

SOCKS5 UDP ASSOCIATE uses **direct egress from this host**, never the public TCP proxy
pool. This remains the compatible default (`--udpMode direct`). Use `--udpMode off` to
reject UDP ASSOCIATE without opening a UDP relay. `/stats` advertises `udp_mode`.
TCP CONNECT and SOCKS CONNECT do not carry ICMP and do not imply anonymous UDP support.

## Configuration

Flags override an optional `--config` JSON/INI file, which overrides defaults. The INI
form accepts a `[database] path = …` section key.

| Flag | Default | Meaning |
|------|---------|---------|
| `--dbPath` | `data.db` | SQLite path |
| `--workers` | `50` | validation worker pool size |
| `--timeout` | `30s` | total per-proxy validation timeout (list/IP fetch and per-proxy check) |
| `--connectTimeout` | `5s` | connect (+SOCKS handshake) timeout per proxy — dead proxies fail fast |
| `--checkInterval` | `60s` | background re-validation cadence |
| `--maxProxyAge` | `24h` | drop proxies not re-validated within this window (0 disables) |
| `--maxRecheckInterval` | `15m` | cap on adaptive per-proxy recheck cadence (0 = recheck every cycle) |
| `--honeypot` | `true` | reject proxies that tamper with (inject into) HTTP responses |
| `--discover` | `false` | background job: expand the pool from known proxies (validate-only strategies below) |
| `--discoverInterval` | `30m` | discovery cadence (`0` = continuous, pass after pass) |
| `--discoverExpandSample` | `400` | known proxies sampled per pass for expansion |
| `--discoverSeqSpan` | `4` | sequential-IP: test ip ± N on the same port |
| `--discoverPortWindow` | `6` | port-window: test port ± N on the same host |
| `--discoverAdaptiveRounds` | `2` | follow-up rounds that widen around each found proxy to grab whole blocks (`0` off) |
| `--discoverGapFill` | `true` | sweep the full port range of the top port-farm hosts to fill gaps between clusters |
| `--discoverGapFillHosts` | `8` | number of top port-farm hosts to gap-fill per pass |
| `--discoverScan` | `false` | also run the expensive /24 neighbor port-scan (low yield) |
| `--discoverMinDensity` | `3` | min known proxies in a /24 to scan its neighbors (`--discoverScan` only) |
| `--relayAddr` | `127.0.0.1:3333` | HTTP relay bind (forwards HTTP + tunnels HTTPS via CONNECT) |
| `--apiAddr` | `127.0.0.1:8000` | API bind |
| `--socksAddr` | `127.0.0.1:1080` | client SOCKS5 listener bind (CONNECT + UDP ASSOCIATE; `off` to disable) |
| `--maxFailover` | `5` | max upstream proxies tried per request/tunnel |
| `--chainLength` | `1` | route each tunnel through N chained proxies (extra anonymity) |
| `--stickyHeader` | _(off)_ | request header for session affinity (pins a session to an upstream) |
| `--stickyTTL` | `10m` | sliding idle lifetime of a sticky-session pin |
| `--sources` | _(built-in)_ | comma-separated proxy-list URLs (replaces the built-in set) |
| `--proxyUser` / `--proxyPass` | _(off)_ | require auth on the relay (Basic) **and** SOCKS5 (user/pass) |
| `--maxHosts` | `1048576` | (scan) cap on expanded host IPs |

A ready-to-edit [`config.example.json`](config.example.json) lists every field; pass it
with `--config config.example.json`.

## Proxy sources

The checker harvests candidates from re-verified public lists (HTTP/SOCKS4/SOCKS5), then
validates every one before storing it. The built-in set is `publicProxyURLs` in
[`checker/checker.go`](checker/checker.go); override it without recompiling via
`--sources url1,url2` (or a `"sources": [...]` config array). Each source's type is inferred
from its URL. The parser normalizes each line — bare `ip:port`, `scheme://ip:port`, and
trailing columns are all accepted, and junk lines are dropped.

**On "https" sources:** there is no usable public list of true *TLS-to-proxy* (https)
proxies — files named `…-https.txt` contain plaintext HTTP proxies that support `CONNECT`,
which belong in the http pool. Any validated **http/socks** proxy already carries HTTPS
traffic: the client (or the relay) sends `CONNECT host:443` to the proxy, the proxy opens a
raw tunnel, and end-to-end TLS runs **inside** that tunnel — the proxy never sees the
plaintext. That's why `/proxy/https` (dial-scheme = TLS-to-proxy) is legitimately sparse
while http/socks proxies are your HTTPS-capable pool.

## API

`GET /proxy/{type}` where `type` ∈ `http | https | socks4 | socks5`. Here `type` is the
**dial scheme** of the proxy, not its capability. `https` means a *TLS-to-proxy* server
(you speak TLS to the proxy itself) — those are rare in the wild, so **`/proxy/https` is
normally near-empty**. This is expected, not a bug: public "https proxy" lists actually
contain plaintext **http** proxies that support `CONNECT`, so they live in `/proxy/http`.
For **HTTPS traffic**, use any `http`/`socks` proxy — the relay auto-tunnels HTTPS through
them via `CONNECT` (see `checker/https_smoke_test.go` for the proof).

- `time` — max response time in **seconds** (float), e.g. `?time=1.5`
- `minutes` — max age since last check (default `30`; `0` disables)
- `anon` — anonymity tier filter: `elite` (no proxy-revealing headers), `anonymous`
  (proxy detectable but your IP hidden), or `unknown` (validated but not classified —
  the header-reflecting endpoint wasn't reached). Transparent proxies (that leak your IP)
  are never stored. Empty = any tier.
- `country` — 2-letter country code (e.g. `US`), and `asn` — case-insensitive substring of
  the `AS<n> <org>` string (e.g. `asn=cloudflare`). Both use the background geo enrichment
  (only enriched proxies match).
- `format` — `json` (array of `{proxy,response_time,last_checked,anon}`, fastest first),
  `text`, `csv`, `curl` (paste-ready `curl -x` lines), or `proxychains` (`[ProxyList]` lines)
- `pick=1` — return a single round-robin proxy; `session=ID` pins that session to one proxy
  (sliding TTL) for a stable egress IP; add `rotate=1` to force a fresh pick

`GET /proxy.pac` serves a browser proxy-auto-config pointing at the relay with the fastest
fresh http proxies as fallbacks.

An empty match is `200` with an empty body. `GET /` serves HTML docs. Probes: `GET /health`
→ `ok` (liveness, always 200); `GET /ready` → `200` once ≥1 validated upstream exists, else
`503` (readiness — use as a k8s readinessProbe / LB gate).

Observability: `GET /stats` returns JSON `{proxies:{<type>:count}, relay:{…counters}}`;
`GET /metrics` returns the same in Prometheus text format (`proxymachine_proxies`,
`proxymachine_relay_requests_total`, `…_failures_total`, `…_upstream_attempts_total`);
`GET /upstreams` lists each relay upstream's live health (ewma latency, consecutive fails,
circuit state); `GET /ready` gates on ≥1 validated upstream.

## Security defaults

The API, HTTP relay and SOCKS5 listener all bind to **loopback** by default — a fresh
install is **not** an open proxy. To expose the relay/SOCKS on a network, widen the bind
(e.g. `--relayAddr 0.0.0.0:3333`) **and** set `--proxyUser`/`--proxyPass`: relay requests
then need Basic `Proxy-Authorization` and SOCKS5 clients need RFC 1929 username/password
(the credential is hop-by-hop-stripped / never forwarded upstream). Binding either to a
non-loopback address **without** `--proxyUser` logs a loud open-proxy warning. The relay
caps a request body at 32 MiB (returns `413` above it). Disable the SOCKS5 listener
entirely with `--socksAddr off`.

## Docker

```sh
docker build -t proxymachine .
# Safe default (loopback-only, so bind-mount a data volume and exec in, or expose explicitly):
docker run -p 3333:3333 -p 8000:8000 -p 1080:1080 -v pm:/data proxymachine \
  --relayAddr 0.0.0.0:3333 --apiAddr 0.0.0.0:8000 --socksAddr 0.0.0.0:1080 \
  --proxyUser u --proxyPass p
```

The image is a static single binary on Alpine (CGO-free). Exposing on `0.0.0.0` **requires**
`--proxyUser`/`--proxyPass` or you run an open proxy.

## Tests

```sh
go test -race ./...
```

## Notes / limitations

- The relay forwards plaintext HTTP **and** tunnels HTTPS/any-TCP via `CONNECT`. A
  client-facing **SOCKS5** listener (CONNECT only;
  no BIND/UDP) tunnels through the same upstreams. Both dial upstream http/https/socks4/socks5
  proxies with the correct scheme; an https upstream's TLS hop is not cert-verified (free
  proxies rarely present valid certs) — the client's end-to-end TLS inside the tunnel is
  unaffected and still authenticates the real target.
- Upstream selection is **health-ranked**: alive/unknown proxies rotate (IP diversity);
  proven-slow ones are demoted and a proxy with a run of failures trips a **circuit
  breaker** (skipped for a cooldown). Each request tries at most `--maxFailover` upstreams,
  and each attempt is time-bounded so a hanging dead proxy can't eat the request budget.
- **Session affinity** (`--stickyHeader`): relay/CONNECT requests carrying the header are
  pinned to the upstream they last succeeded through (sliding `--stickyTTL`), so sites that
  bind a session to the egress IP keep the same IP. Failover still applies if the pin dies.
- **Proxy chaining** (`--chainLength N`): each tunnel is routed through N distinct proxies in
  sequence (nested CONNECT/SOCKS handshakes) for extra anonymity — slower and more fragile.
- **Honeypot detection** (`--honeypot`): a proxy that rewrites/injects into plaintext HTTP
  responses is rejected during validation (TLS-MITM proxies already fail target-cert checks).
- **Adaptive recheck**: a proxy's re-validation interval grows with each consecutive success
  (up to `--maxRecheckInterval`), so stable proxies aren't re-checked every cycle.
- **SOCKS5 UDP ASSOCIATE**: the listener relays UDP (DNS/QUIC). NOTE: UDP egresses **directly**
  from this host (upstreams are TCP-only) — it is not anonymized through the proxy pool.
- **Integration**: `GET /proxy.pac`, and `?format=csv|curl|proxychains`; `?pick=1`/`?session=`
  for on-demand rotation.
- socks4/4a proxies are validated (dialed through with the `pkg/socks` client, since
  net/http can't proxy socks4) and served/egressed like the other types.
- Failover replays only idempotent methods (GET/HEAD/OPTIONS/TRACE/PUT/DELETE); POST/
  PATCH are not retried across upstreams, to avoid duplicate side effects.
- SQLite is opened with a single connection (`SetMaxOpenConns(1)`) so concurrent
  checker-writes and API/relay-reads can't race to `SQLITE_BUSY`.
