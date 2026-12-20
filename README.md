# Zero-Proxy

Zero-dependency, zero-spill, fixed-buffer `HTTP/1.1` + `TLS 1.3` + `ACME v2` reverse proxy, closed-loop L7 load balancer, hybrid post-quantum channel binding (`blindbind`), and pure-Rust `XDP/eBPF` packet filter + 64-bit RFC 9669 eBPF ISA compiler/verifier/VM (`xdp`) written in Rust (`Cargo.lock` external crates == `0`) by Blind Labs.

| Property | Specification |
| :--- | :--- |
| **Repository** | https://github.com/blindlabs-ai/zero-proxy |
| **External Rust Crates** | `0` (`Cargo.lock` has zero third-party dependencies; Rust `std`, sibling Rattle core `proxy_core`, and system OpenSSL 3.x) |
| **Formal Core & Proofs** | Native Rattle `.rt` crate (`proxy_core`, re-exported as `zero_proxy::rattle_core`) built via `zero build` / `zero test`; `11` AnTT theorems (`proved = True`, `0` axioms, `0` holes) |
| **Zero-Spill Safety Model** | `#[forbid(unsafe_code)]` across all non-FFI modules; fixed `64 KiB` header buffers; `Copy` `ProxyError`; register-only DAG eBPF; Nightly Miri clean |
| **L7 Load Balancer & Shield** | `P2C` Peak-EWMA, `RoundRobin`, `IpHash`, 3-strike circuit breaker + single-token half-open recovery, per-route bulkheads, split phase timeouts, `route_defer_first_byte`, SSE flush, WebSocket `101` splice |
| **Multi-Tenant Cell Scaling** | Sorted `include_dir` drop-ins with atomic `SIGHUP` rollback, isolated per-host `host_rps`, `PROXY protocol v2` + `trusted_proxies`, loopback `admin_listen` (`/healthz`, `/readyz`, `/metrics`) |
| **TLS, PQ & XDP Surface** | OpenSSL 3.x TLS 1.2+/1.3, SNI hot-swap, RFC 8555 ACME v2, hybrid Ed25519 + ML-DSA-87 RFC 8446 binding, pure-Rust XDP/eBPF + cBPF + `SO_REUSEPORT` compiler/verifier/VM |
| **Composable Layer Architecture** | Zero-cost static monomorphization (`ProxyServer<H, C>`, `StackBypassHook`, `StaticBypassChain`, `UdpDatagramClassifier`, `UdpMagicFilterSpec`) verified in `--cubical --safe` Agda (`agda/ZeroProxyComposableLayers.agda`) |
| **License** | Apache License, Version 2.0 ([LICENSE](LICENSE) & [NOTICE](NOTICE)) |

---

![zero-proxy + Rattle proxy_core optimization and verification receipts](assets/zero_proxy_rattle_bench.svg)

## Native Rattle Core (`proxy_core`) & `zero --perf` Receipts

`Cargo.toml` integrates the sibling local Rattle protocol core `proxy_core` (`../zero-proxy-rattle/crates/proxy_core`, re-exported as `zero_proxy::rattle_core`) with **zero** third-party crates (`Cargo.lock` external `"source ="` count == `0`):

- **Native `.rt` Build via `zero`:** `proxy_core/src/lib.rt` carries `#![dialect(Rust)]`, which plain `cargo` rejects. Build and test with `zero build --release` and `zero test --release --lib` so `zero` compiles `proxy_core` natively alongside `zero-proxy`.
- **Verified Proof Seam (`11` AnTT Theorems, `proved = True`):** `zero-proxy-rattle/crates/proxy_core/proofs/ProxyCore.antt` proves `0`-axiom, `0`-hole invariants over the abstract `Nat`/`Bool` model:
  - Token bucket safety & conservation (4): `refill-preserves-bound`, `take-preserves-bound`, `take-conserves-tokens`, `take-rejected-unchanged`.
  - Counterfactual knockouts (2): `take-exceeding-cap-knockout`, `bucket-knockout-disjoint`.
  - MessagePack framing bounds (5): `msgpack-bin8-lt-bin16`, `msgpack-bin16-lt-bin32`, `msgpack-bin8-lt-bin32`, `msgpack-bin-header-min-two`, `msgpack-bin-header-max-five`.
- **`zero --perf` Self-Optimization (`src/blindbind/sha3.rs`):** Replaced runtime `% 5` inside `keccak_f1600` at loop depths 2 and 3 (`[PERF-04 high]`, `240c` + `360c` = `600c` penalty) with `const MOD5: [usize; 10] = [0, 1, 2, 3, 4, 0, 1, 2, 3, 4];`, eliminating both `sha3.rs` `[PERF-04 high]` findings (`2 -> 0`; total `src/` `perf_high` `4 -> 2`, `ed25519.rs` unchanged). Parity verified bit-exact against NIST FIPS 202 vectors plus 512 random SplitMix64 inputs across `SHA3-256`, `SHA3-512`, `SHAKE128`, and `SHAKE256`.

### Verified Benchmark Receipts (`rustc -O -C target-cpu=native`, best of 7 runs)

| Kernel / Path | Before | After | Delta / Throughput |
| :--- | ---: | ---: | ---: |
| `sha3.rs` `[PERF-04 high]` (`zero --perf`) | `2` (`600c`) | `0` (`0c`) | `-100%` findings |
| `src/` total `perf_high` (`zero --perf`) | `4` | `2` | `ed25519.rs` unchanged |
| `SHA3-256` (`136 B`, 1 block) | `1902.04 ns` | `1792.86 ns` | `1.061x` (`-5.7%` latency) |
| `SHA3-256` (`4 KiB`, 31 blocks) | `30097.12 ns` (`129.8 MiB/s`) | `27088.50 ns` (`144.2 MiB/s`) | `1.111x` (`-10.0%` latency) |
| `proxy_core::parse_request_line` (`32 B` GET) | -- | `59.72 ns` | `16.74 Mreq/s` |
| `proxy_core::scan_header_terminator` (`79 B` header) | -- | `50.89 ns` | `19.65 Mops/s` |
| `proxy_core::TokenBucket::try_take` (milli-token) | -- | `2.01 ns` | `496.86 Mops/s` |

---

## Why Zero-Proxy?

- **Zero External Crate Supply Chain:** `Cargo.toml` `[dependencies]` is empty (`Cargo.lock` external `"source ="` count == `0`), linking solely against Rust `std` and the host OS's FIPS/system-patched `libssl` and `libcrypto` 3.x.
- **Strictly Isolated FFI Boundary:** `#[forbid(unsafe_code)]` is enforced across `acme`, `blindbind`, `config`, `error`, `http`, `lb`, `proxy`, `ratelimit`, `xdp`, `main`, `examples`, and every integration test. Direct OpenSSL 3.x and POSIX signal FFI lives exclusively in `src/tls.rs`, backed by `#[cfg(miri)]` stubs so `cargo +nightly miri test --lib` passes with `0` undefined behavior.
- **Closed-Loop L7 Load Balancing & Outlier Ejection (`src/lb.rs`):** Multi-backend weighted pools with Power-of-Two-Choices Peak-EWMA (`p2c_ewma`), `round_robin`, and `ip_hash`, passive 3-strike circuit breaking with single-token half-open recovery, active TCP and HTTP `/healthz` probes (with optional redacted `health_check_header`), safe/idempotent-only retries (`lb::is_retry_safe`), and Little's-Law per-route concurrency bulkheads (`route_max_inflight`).
- **Default Live-Failure Shields (`src/proxy.rs`, `src/http.rs`, `src/ratelimit.rs`):** Independent phase timeouts, default `route_defer_first_byte` to prevent truncated `200 OK` responses, immediate SSE chunk flushing, native `101 Switching Protocols` WebSocket splicing, persistent Keep-Alive socket reuse, `StaticDigestCache` + `304 Not Modified`, 4-way set-associative exact-key rate limiting, post-TLS `429 Retry-After`, and fast ACME retry backoff.
- **Pure-Rust XDP/eBPF Packet Filter, Bytecode Compiler, Verifier & VM (`src/xdp/`):**
  - `zero_proxy::xdp::filter_packet` parses Ethernet II (`14 B`) -> up to 2 stacked `802.1Q`/`802.1ad` QinQ VLAN tags -> IPv4 (variable IHL `5..=15`) or IPv6 -> configurable UDP port (default `:9000` via `UdpFilterConfig`) -> 32-byte `UdpPacketHdr` (configurable magic default `"ZPX1"`, erasure-coded data/parity slot/flag rules, frame offset + payload bounds, keyed SipHash-2-4 header MAC), passing all other traffic (`SSH`, `HTTPS`, `DNS`, `QUIC`, `ARP`, `ICMP`) untouched (`XdpAction::Pass`).
  - `zero_proxy::xdp::bpf_emit` compiles standalone 64-bit RFC 9669 / Linux eBPF bytecode directly from safe Rust (`0` C/Clang toolchain, `0` stack spills, `0` backward jumps), statically verifies `PTR_TO_PACKET` bounds + `[umin, umax]` ranges + DAG termination (`verify_bpf_program`), and executes a bounds-checked 64-bit eBPF VM (`execute_bpf_program`) with 100% verdict parity against `filter_packet`.
- **Hybrid Post-Quantum TLS 1.3 Channel Binding (`src/blindbind/`):**
  - Pure-Rust RFC 8446 Section 7.5 TLS 1.3 exporter channel binding combining RFC 8032 Ed25519 and NIST FIPS 204 ML-DSA-87 (`pk = 2592 B`, `sig = 4627 B`), unconditionally stripping spoofed inbound headers and emitting `X-BlindBind-Verified: 1` only for cryptographically verified peers.
- **Zero-Downtime TLS 1.3 + SNI Hot-Swap & Pure-Rust ACME v2 (`src/tls.rs`, `src/acme.rs`, `src/proxy.rs`):**
  - Enforces `SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_CIPHER_SERVER_PREFERENCE` with exact and wildcard SNI dispatch (`SSL_set_SSL_CTX`), async-signal-safe `SIGHUP` hot-reload, graceful `SIGTERM`/`SIGINT` drain, and a full RFC 8555 `HTTP-01` (`ES256` JWS) client with automatic 30-day renewal.
- **Independent Edge & Certificate Transparency Verifier (`scripts/verify_edge_integrity.py`):**
  - Zero-dependency Python 3 verifier auditing live TLS 1.3 enforcement, embedded RFC 6962 CT SCTs, leaf SPKI SHA-256 parity (`/.well-known/edge-integrity.json`), RFC 9530 `Content-Digest`, HSTS preload, and optional DNS `CAA`.

---

## Closed-Loop L7 Load Balancer (`src/lb.rs`)

Routes configured via `route` (prefix-stripping) or `route_preserve` (path-preserving) accept single targets or comma-separated weighted backend pools (`10.0.1.10:3001@2,10.0.1.11:3001@1`). Every pool is managed by a lock-free `UpstreamPool` with closed-loop feedback:

- **Load-Balancing Strategies (`lb_strategy` / `--lb-strategy`):**
  - `p2c_ewma` (default): Power-of-Two-Choices sampling two eligible backends and picking the lower weighted latency-queue cost `(inflight + 1) * ewma_us / weight`.
  - `round_robin`: Lock-free atomic cursor across currently eligible backends.
  - `ip_hash`: Deterministic SplitMix64/FNV client-IP affinity (`hash_ip`) with automatic nearest-healthy-slot fallback when the primary backend is ejected.
- **Passive 3-Strike Circuit Breaker & Single-Token Half-Open Recovery:**
  - Three consecutive passive request failures (`unhealthy_threshold = 3`) trip a backend's circuit open for `5,000 ms` base backoff (`eject_base_ms`), doubling exponentially per consecutive trip up to `60,000 ms` (`eject_max_ms`).
  - When `eject_until_ms` expires, `UpstreamPool` transitions the slot to half-open and uses an atomic `probe_inflight` compare-and-exchange so **at most one** request holds the exclusive recovery probe token (`BackendLease`). Success resets failure counters and restores the backend; failure immediately re-ejects it with the next backoff exponent, preventing thundering-herd recovery stampedes.
- **Active TCP & HTTP `/healthz` Probes (`health_check_path`, `health_check_interval_ms`, `health_check_header`):**
  - When `health_check_interval_ms > 0` (default `2000` ms), `spawn_health_probes` runs a background thread (`zero-proxy-hc`) performing TCP connect checks (`1000` ms probe timeout) and optional HTTP/1.1 `GET <health_check_path>` checks accepting `2xx`/`3xx` responses (`3` consecutive failures eject; `2` consecutive successes heal).
  - For authenticated upstream health endpoints, `health_check_header = <Name>: <Value>` (`--health-check-header`) attaches a custom probe header validated fail-closed by `validate_health_header` (rejecting CR, LF, NUL, non-ASCII, and header-name whitespace/colons). Header secrets are redacted in `Debug` output (`"<redacted>"`) and are never printed to stderr or exposed in `/metrics`.
- **Safe Connect & Idempotent Retries (`lb::is_retry_safe`):**
  - Connect failures (`0` request bytes sent upstream) fail over immediately to another healthy backend in the pool.
  - Once request bytes have touched an upstream socket, retries are permitted **only** for strictly safe/idempotent methods (`GET`, `HEAD`, `OPTIONS`) when `0` response bytes have been committed to the client. Mutating methods (`POST`, `PATCH`, `PUT`, `DELETE`) are never retried after a single request byte has been sent upstream.
- **Little's-Law Per-Route Bulkheads (`RouteBulkhead` / `route_max_inflight`):**
  - Enforces `L = lambda * W` per route (`route_max_inflight = [host] <prefix>=<n>`), bounding concurrent inflight requests with a lock-free `BulkheadGuard`. When saturated, the route fails closed immediately with `503 Service Unavailable` and `Retry-After: 1` so a slow upstream endpoint cannot exhaust `max_connections` and starve independent fast or control routes.

---

## Default Live-Failure Shields

`zero-proxy` applies defensive defaults across every stage of the request lifecycle (`src/config.rs`, `src/proxy.rs`, `src/http.rs`, `src/ratelimit.rs`, `src/error.rs`):

- **Split Phase Timeouts:**
  - `upstream_connect_timeout_ms = 1000` (`1 s` TCP connect budget)
  - `upstream_timeout_ms = 10000` (`10 s` TTFB / response-header budget)
  - `stream_idle_timeout_ms = 60000` (`60 s` inter-chunk body, SSE, and WebSocket idle budget)
  - `max_request_duration_ms = 60000` (`60 s` absolute end-to-end request deadline)
  - Client-facing Slowloris and drain guards: `header_timeout_ms = 5000`, `idle_timeout_ms = 30000`, `keepalive_idle_ms = 15000`, `keepalive_max_requests = 100`, `drain_timeout_ms = 10000`.
- **Default First-Byte Response Shield (`route_defer_first_byte`):**
  - Enabled by default (`true` unless overridden with `route_defer_first_byte = [host] <prefix>=false`). For body-bearing responses (skipping `HEAD`, `1xx`/`204`/`304`, `Content-Length: 0`, and `101 Switching Protocols`), `zero-proxy` waits for the first non-empty body byte under the TTFB deadline before committing HTTP response headers to the client. If an upstream crashes immediately after sending `200 OK` headers with `0` body bytes, the client receives a clean `502 Bad Gateway` (or safe failover) instead of a truncated `200 OK`.
- **SSE Chunk Flush & Native `101` WebSocket Splice:**
  - Responses with `Content-Type: text/event-stream` or chunked transfer encoding call `flush()` after every forwarded chunk (`flush_each_write`) so Server-Sent Events stream with zero proxy buffering delay.
  - Valid `101 Switching Protocols` responses preserve `Upgrade` and `Connection` headers and enter `splice_websocket`, forwarding full-duplex frames until idle timeout (`stream_idle_timeout_ms`), peer close, or graceful shutdown.
- **Explicit Keep-Alive Socket Reuse:**
  - Persistent `HTTP/1.1` connections reuse two preallocated `64 KiB` buffers across up to `keepalive_max_requests` (`100`) sequential or pipelined requests (`copy_within` tail preservation), cutting repeated TLS handshakes on browser and SDK bursts.
- **`StaticDigestCache` & `304 Not Modified`:**
  - Static routes and `/.well-known/edge-integrity.json` share a bounded (`256`-entry) `(size_bytes, mtime_ns)` LRU SHA-256/ETag cache (`StaticDigestCache`), eliminating duplicate disk hashing on warm hits and returning `304 Not Modified` when `If-None-Match` matches the cached `ETag`.
- **4-Way Exact-Key Rate Limiting, `PROXY protocol v2` & `trusted_proxies`:**
  - `RateLimiter` and `IpConnLimiter` (`src/ratelimit.rs`) use lock-free 4-way set-associative fixed-memory tables keyed by canonical 64-bit IPv4 or IPv6 `/64` identifiers with generation tags and active-connection slot pinning (`active > 0`), preventing hash-collision collateral throttling between unrelated clients.
  - `parse_proxy_v2_header` parses binary HAProxy `PROXY protocol v2` preambles only from peers matching `trusted_proxies` CIDRs, and `extract_client_ip` walks `X-Forwarded-For` right-to-left skipping trusted proxy hops (falling back to the TCP peer IP if untrusted or malformed).
- **Post-TLS `429 Retry-After`:**
  - On TLS listeners, per-IP rate limiting executes after completing the TLS handshake so throttled clients receive a lawful `429 Too Many Requests` response carrying `Retry-After` and `Strict-Transport-Security` instead of an uninformative pre-TLS connection reset.
- **Fast ACME Renewal Backoff:**
  - When ACME certificate issuance or renewal encounters a transient error, the `zp-acme` loop retries on a `[60, 300, 900, 3600]` second schedule (`1m -> 5m -> 15m -> 1h`) instead of waiting the full `acme_check_interval_secs` (`43200` s / `12h`).
- **Loopback Admin Control Plane (`admin_listen` / `--admin-listen`):**
  - Strictly validates a loopback bind address (`127.0.0.1` or `::1`, failing closed otherwise) and serves unauthenticated `GET`/`HEAD` diagnostics locally:
    - `/healthz`: `200 OK` (`{"status":"ok"}`) or `503 Service Unavailable` (`{"status":"shutting_down"}`) during drain.
    - `/readyz`: `200 OK` when not draining and every `UpstreamPool::is_ready()` is true; `503 Service Unavailable` otherwise.
    - `/metrics`: JSON snapshot of request counters, retries, static cache hits, `304` responses, WebSocket upgrades, active connections, reload count, per-pool/per-backend EWMA + circuit-breaker telemetry, and per-route bulkhead counters (with probe header secrets excluded).

---

## Cell-Based Multi-Tenant Scaling

`zero-proxy` scales cleanly from a single backend to 100+ isolated enterprise tenant cells using host-scoped routing, sorted drop-in configs, isolated per-host rate limits, and L4 front-end load balancers:

### 1. Sorted `include_dir` Drop-Ins with Atomic `SIGHUP` Rollback

Set `include_dir = /etc/zero-proxy/tenants.d` (or `--include-dir`) in the main configuration file:
- `ProxyConfig::finalize` inspects the directory with `fs::symlink_metadata`, ignores hidden dotfiles and non-`.conf` files, **fails closed** on symlinks, non-regular `.conf` files, or unreadable entries, and sorts `*.conf` filenames in ascending byte order.
- Nested `include_dir` directives inside included tenant files are strictly rejected so configuration cycles cannot occur.
- On `SIGHUP` (or `ProxyHandle::reload`), `ProxyConfig::reload_from_file` parses and validates the main config plus every `*.conf` drop-in into a fresh config before touching live state. If any tenant file has a syntax error, duplicate route, duplicate `host_rps`, or invalid CIDR/port, the reload returns `Err` and **rolls back atomically**, keeping all existing tenants serving with zero dropped connections.

### 2. Per-Host Isolated Rate Limits (`host_rps`)

Assign dedicated token-bucket budgets per tenant hostname via `host_rps = <host>=<rps>[:<burst>]` (or `--host-rps`):
- `ProxyState` maintains one dedicated `Arc<RateLimiter>` per configured normalized hostname (hot-reloaded on `SIGHUP`).
- After parsing `Host` (ignoring optional `:port`) and resolving the real client IP via `trusted_proxies`, `zero-proxy` enforces that host's independent `RateLimiter` before proxying. Exhausting `tenant-a.example.com` returns `429 Too Many Requests` + `Retry-After` strictly for that client on `tenant-a.example.com` while leaving `tenant-b.example.com` completely unaffected.

### 3. Shared-Cell vs. Dedicated-Silo Routing

Longest-prefix host-scoped `route` / `route_preserve` rules let operators combine a shared multi-tenant cell with isolated dedicated silos behind one proxy edge (see [configs/multitenant.conf](configs/multitenant.conf)):
- **Shared Cell (`shared.db.example.com`):** Multiple tenants share a balanced backend pool with conservative `host_rps` and per-route `route_max_inflight` bulkheads protecting `/api/ws/live` and `/api/`.
- **Dedicated Silo (`acme-corp.db.example.com`):** Regulated or high-volume tenants route by `Host` header to dedicated weighted backend pools (`10.200.2.10:3001@2,10.200.2.11:3001@1`) with dedicated `host_rps`, `route_max_body`, and `route_max_inflight` budgets.

### 4. L4 `VRRP` / NLB `PROXY protocol v2` High-Availability Topology

```text
  Internet / Enterprise Clients
                |
        +-------+-------+
        |  L4 VRRP VIP  |   (keepalived active/standby OR Cloud NLB)
        |  PROXY prot v2|   (forwards true client IP in binary header)
        +-------+-------+
          /           \
         v             v
  +-------------+ +-------------+
  | zero-proxy  | | zero-proxy  |   trusted_proxies = 10.0.0.0/8
  |  Node A     | |  Node B     |   include_dir = /etc/zero-proxy/tenants.d
  | :443 / :80  | | :443 / :80  |   admin_listen = 127.0.0.1:9090
  +------+------+ +------+------+
         |               |
         +-------+-------+
                 |  X-Forwarded-For / HTTP/1.1 Keep-Alive / 101 WS
        +--------+--------+
        |                 |
        v                 v
  Shared Cell Pool   Dedicated Silo Pool
  (10.200.1.10..11)  (10.200.2.10..11)
```

- L4 load balancers (`keepalived` VRRP or cloud NLB) preserve client source identity across NAT/VIP hops using `PROXY protocol v2`.
- Each `zero-proxy` edge instance accepts `PROXY protocol v2` only from CIDRs listed in `trusted_proxies`, enforces per-IP and per-host limits against the authentic client address, terminates TLS 1.3 with SNI hot-swap, and forwards `X-Forwarded-For` to upstream pools.

---

## Quickstart

### 1. Build Release Binary & Run End-to-End Example

```bash
# Recommended (compiles native Rattle proxy_core/src/lib.rt):
zero build --release
zero test --release --lib

# Legacy Cargo examples (after stripping #![dialect(Rust)] if building without zero):
env -u RUSTFLAGS cargo run --example reverse_proxy --release --offline
```

### 2. Run Reverse Proxy from CLI or Config File

Run directly from CLI flags:

```bash
./target/release/zero-proxy \
  --listen 127.0.0.1:8080 \
  --admin-listen 127.0.0.1:9090 \
  --lb-strategy p2c_ewma \
  --health-check-path /healthz \
  --route /api/=127.0.0.1:9001,127.0.0.1:9002 \
  --route-max-inflight /api/=128 \
  --route /=127.0.0.1:9000
```

Or run from a general-purpose or multi-tenant configuration file:

```bash
# Single-node example:
./target/release/zero-proxy --config configs/example.conf

# Multi-tenant shared-cell + dedicated-silo production template (create /etc/zero-proxy/tenants.d first):
./target/release/zero-proxy --config configs/multitenant.conf

# Zero-downtime config, tenant drop-in, and TLS certificate hot-reload:
kill -HUP $(pidof zero-proxy)

# Graceful in-flight request drain and shutdown:
kill -TERM $(pidof zero-proxy)
```

### 3. Programmatic XDP/eBPF Compilation & Verification

```rust
use zero_proxy::xdp::bpf_emit::{emit_xdp_program, execute_bpf_program, verify_bpf_program};
use zero_proxy::xdp::{filter_packet, UdpFilterConfig};

let cfg = UdpFilterConfig::default();
let prog = emit_xdp_program(&cfg);
let summary = verify_bpf_program(&prog).expect("verifier-clean eBPF program");
assert!(summary.is_dag);

let frame: &[u8] = &[];
let rust_verdict = filter_packet(frame, &cfg);
let ebpf_action = execute_bpf_program(&prog, frame).expect("vm execution");
assert_eq!(rust_verdict.action.as_u32(), ebpf_action);
```

### 4. Library Extensions and Agda Specification (`agda/ZeroProxyComposableLayers.agda`)

`zero-proxy` ships with no hardcoded application routes. Other Rust crates can depend on `zero-proxy` and plug in custom packet hooks, UDP classifiers, and HTTP header names through standard traits:

- **Bypass hooks (`src/bypass_hooks.rs`):** Implement `StackBypassHook` or configure `MagicPrefixUmemHook`, then bind with `ProxyServer::bind_with_safe_layers(cfg, app_hook, udp_classifier)`.
- **UDP classifiers and packet filters (`src/udp_lb.rs`, `src/bpf_filter.rs`):** Implement `UdpDatagramClassifier` or use `FramedMagicUdpClassifier` to match an 8-byte header prefix and session offset for `UdpRelay<C>`.
- **Traffic shaper config (`src/oblivious_shaper.rs`):** Configure `--oblivious-shaper-path`, `--oblivious-pad-header`, and `--oblivious-cover-header` from CLI flags or config files.
- **Agda interface checks (`agda/ZeroProxyComposableLayers.agda`):** Checked with `--cubical --safe --guardedness` and zero axioms to verify hook ordering, kernel safety precedence, and matching filter rules.

```bash
agda -i agda agda/ZeroProxyComposableLayers.agda
```

---

## Repository Layout

```text
Cargo.toml                          # Crate manifest (0 third-party crates; local Rattle proxy_core, LTO release)
Cargo.lock                          # Deterministic lockfile (0 external crates)
assets/zero_proxy_rattle_bench.svg  # Dark-mode ASCII receipt chart (MOD5 LUT, proxy_core, AnTT proofs)
agda/ZeroProxyComposableLayers.agda # Constructive --cubical --safe proof of composable layer laws
configs/example.conf                # General-purpose INI configuration template (HTTP + optional TLS/ACME)
configs/multitenant.conf            # Production multi-tenant shared-cell + dedicated-silo template
examples/reverse_proxy.rs           # Runnable zero-dep HTTP reverse proxy + RFC 9669 eBPF filter demo
src/main.rs                         # CLI entrypoint and daemon lifecycle wiring
src/lib.rs                          # Crate module root (#[forbid(unsafe_code)] on all non-FFI modules)
src/bpf_filter.rs                   # Parametric cBPF (SO_ATTACH_FILTER), XDP & SK_REUSEPORT bytecode emitter
src/bypass_hooks.rs                 # Static monomorphized StackBypassHook, StaticBypassChain & MagicPrefixUmemHook
src/config.rs                       # INI config, include_dir loader, host_rps & CLI validator
src/error.rs                        # Zero-allocation Copy ProxyError & Retry-After HTTP mapping
src/http.rs                         # Fixed-64 KiB smuggling-resistant HTTP/1.1 parser & response writer
src/lb.rs                           # P2C Peak-EWMA, RoundRobin, IpHash, circuit breaker, health probes & RouteBulkhead
src/oblivious_shaper.rs             # Parametric L4 oblivious edge traffic shaper (constant/Poisson ticks & padding)
src/proxy.rs                        # Composable ProxyServer<H, C>, first-byte shield, SSE/WS splice, SIGHUP/admin
src/ratelimit.rs                    # 4-way exact-key RateLimiter, IpConnLimiter, CIDR trust & PROXY protocol v2 parser
src/tls.rs                          # OpenSSL 3.x TLS 1.2+/1.3, SNI hot-swap store, and Miri FFI stubs
src/udp_lb.rs                       # Generic NAT-table UdpRelay<C: UdpDatagramClassifier> & FramedMagicUdpClassifier
src/umem_handoff.rs                 # Zero-copy UMEM SPSC descriptor ring & fair-share CPU handoff ABI
src/acme.rs                         # Pure-Rust RFC 8555 ACME v2 HTTP-01 client & ES256 JWS state machine
src/blindbind/                      # Hybrid Ed25519 + ML-DSA-87 RFC 8446 TLS 1.3 exporter channel binding
src/xdp/                            # Pure-Rust XDP/eBPF packet filter + 64-bit eBPF ISA compiler, verifier & VM
specs/zero_proxy.ntf1               # Formal function-level safety specification
tests/bpf_filter_laws.rs            # Parametric cBPF, XDP, SK_REUSEPORT & cross-protocol knockout tests
tests/bypass_hooks_e2e_test.rs      # Monoid identity, kernel safety dominance, disjoint commutativity & UMEM tests
tests/udp_lb_laws.rs                # Composable UdpRelay<C> NAT, roaming, burst & cBPF coherence tests
tests/oblivious_shaper_e2e.rs       # Parametric oblivious traffic shaping, padding & cover-cap tests
tests/proxy_e2e.rs                  # End-to-end HTTP routing, smuggling rejection, and rate-limit tests
tests/lb_resilience_e2e.rs          # 10-scenario live chaos E2E suite (LB, circuit breaker, bulkheads, shields, admin)
tests/multitenant_e2e.rs            # Multi-tenant include_dir rollback, host_rps isolation & health_check_header E2E
tests/tls_acme_reload_e2e.rs        # End-to-end TLS 1.3, SNI, ACME HTTP-01, SIGHUP reload, and drain tests
tests/blindbind_e2e.rs              # End-to-end hybrid Ed25519 + ML-DSA-87 TLS 1.3 binding integration tests
tests/zipfian_blindbind_fuzz.rs     # Deterministic Zipfian fuzzing and counterfactual knockouts for blindbind
tests/xdp_zipfian_fuzz.rs           # 12,000-packet Zipfian s=1.2 Rust-vs-eBPF-VM parity & MAC/bounds knockouts
scripts/verify_edge_integrity.py    # Zero-dep Python 3 TLS 1.3, CT SCT, SPKI, and Content-Digest verifier
LICENSE                             # Apache License, Version 2.0
NOTICE                              # Attribution and trademark notice
```

---

## Verification & Test Suite

```bash
zero --perf src
zero test --release --lib           # 94 passed; 0 failed; 0 ignored
env -u RUSTFLAGS cargo clippy --all-targets --offline -- -D warnings
env -u RUSTFLAGS cargo test --release --offline
env -u RUSTFLAGS cargo test --release --offline --test lb_resilience_e2e
env -u RUSTFLAGS cargo test --release --offline --test multitenant_e2e
env -u RUSTFLAGS cargo run --example reverse_proxy --release --offline
env -u RUSTFLAGS cargo +nightly miri test --lib
python3 scripts/verify_edge_integrity.py --host example.com
```

---

## Acknowledgments

Special thanks and a public shoutout to the **Ripwire** team for building fast, zero-dependency static code hygiene, AST lint verification (`0` findings across `src/`), structural clone detection, and ranked codebase mapping tooling.

---

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE) and [NOTICE](NOTICE)).

Copyright 2026 Blind Labs.

---

## Live Blind Labs Ecosystem

- **Blind Labs Platform:** [https://blindlabs.ai/](https://blindlabs.ai/) | [Drop-In Engine](https://blindlabs.ai/dropin/) | [Managed Hosting](https://blindlabs.ai/host/) | [Engineering Blog](https://blindlabs.ai/blog/)
- **BlindVPN (Powered by Zero-Dependency Rust):** [https://blindvpn.lol/](https://blindvpn.lol/) | [Guides & Benchmarks](https://blindvpn.lol/guides/) | [Linux VPN](https://blindvpn.lol/guides/linux-vpn/) | [Post-Quantum VPN](https://blindvpn.lol/guides/post-quantum-vpn/) | [WASM Lab](https://blindvpn.lol/lab)
