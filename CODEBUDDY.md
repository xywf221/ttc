# CODEBUDDY.md

This file provides guidance to CodeBuddy Code when working with code in this repository.

## Project

TTC is a Go proxy protocol implementation with a local SOCKS5/HTTP client and a remote relay server. It is not a general-purpose VPN: the distinguishing feature is TLS-aware transport selection and ClientHello camouflage while keeping the end-to-end TLS session intact.

- `full`: the client opens a real TLS connection to the TTC server, sends a per-user setup block, then relays the payload inside that TLS tunnel (trojan-like). Used for non-TLS streams.
- `sni`: only the SNI of the app's ClientHello is changed to `<b32(user)>.<encrypted token>.<mask_domain>`. The server restores the original ClientHello byte-for-byte and forwards it to the real target. After the first record, bytes are relayed untouched.
- `obfs`: the whole ClientHello is sealed into a bogus handshake record; the server unseals it and forwards the original. After the first record, relay is raw.

## Commands

```sh
go build ./...
go build -o ttc-client ./cmd/ttc-client
go build -o ttc-server ./cmd/ttc-server

gofmt -w .
go vet ./...
go test ./...
go test -race -count=1 ./...
```

Run one test or one package:

```sh
go test ./internal/e2e -run TestTLSVersions -v
go test ./internal/client -run TestSniffCache -v
go test ./internal/wire -v
```

Benchmarks (throughput/handshake, includes TTC client+server):

```sh
go test -run '^$' \
  -bench 'Benchmark(TLSDirect|TLSThroughSNI|TLSThroughFull|AutoNoCache|AutoCache|Handshake)' \
  -benchtime=1s -count=3 ./internal/e2e
```

Run the binaries. The CLI only accepts a JSON config path; every option lives in the file:

```sh
./ttc-client client.json
./ttc-server server.json
./ttc-client --help
```

If `go` dependency verification times out against `sum.golang.org` in this environment, use `GOSUMDB=off` for `go get`/`go mod tidy`.

## Architecture

```
local app
  -> client listener (one port, SOCKS5 or HTTP)
     -> Proxy.Serve / handleConn: first byte 0x05 => SOCKS5, 'A'-'Z' => HTTP
     -> handleSOCKS / handleHTTP
     -> Proxy.open: transport selection
        -> full: outer TLS + setup
        -> sni : rewrite SNI, send first record
        -> obfs: seal ClientHello in a fake record
  -> TTC server (one listener)
     -> handle: inspect first record
        -> sni : per-user key -> restore original hello -> target
        -> full: ALPN ttc-full/1 -> TLS -> ReadSetup -> target
        -> obfs: marker + user + sealed setup -> target
     -> raw relay after the first record (sni/obfs) or inside TLS (full)
```

### Transport selection and sniffing

`internal/client/client.go` is the core.

- `auto` in `open`: HTTP CONNECT always sniffs because it is a strong tunnel hint and the ClientHello is needed anyway. SOCKS5 only sniffs when the target port is in `sniff_ports` (`all`, `common`, or an explicit list).
- `sniffCache` (`internal/client/cache.go`) is an LRU with TTL keyed by `host:port`:
  - positive hit: bypass the port whitelist and use sni/obfs; the ClientHello is still read to build the frame.
  - negative hit: a destination definitively seen as non-TLS goes straight to `full`, skipping `sniff_timeout`.
  - timeouts/partial records are not cached.
- `sniff` consumes bytes, not `Peek`. `clientReader` replays the consumed prefix plus remaining buffered/raw bytes. This exists because a timed-out `bufio.Peek` leaves a sticky error in the reader and would kill the subsequent `full` relay. Do not replace this with `Peek` without preserving the replay logic.
- `handleConn` performs a first-byte `Peek` only for protocol dispatch; a timeout there closes the connection, so no reuse is involved.

### Protocol invariants

- sni and obfs only transform the first ClientHello. Everything after it is a raw relay. The TLS session is end-to-end between the app and the real target; the TTC server is a relay, not a MITM.
- The server must rebuild the original ClientHello **byte-identically** for the TLS transcript to validate. `buildSNI` does a self-check (`RestoreSNI` result must equal the input) and falls back to obfs/full when it cannot.
- `mask_domain` must match on client and server. Visible SNI is `<b32(user)>.<token>.<mask_domain>`; the mask gives the token a benign parent domain and a split point. It should resolve to the server (wildcard DNS) for active-probe resistance.
- Usernames are limited to 39 bytes because sni puts the base32-encoded name in one DNS label. Usernames are visible in sni/obfs and hidden inside TLS in full.
- `full` uses ALPN `ttc-full/1` and `wire.WriteSetup` / `wire.ReadSetup` for the user + sealed setup block.
- `internal/wire` owns the setup block, SNI token, address encoding, user prefix, and AES-256-GCM helpers. `internal/hello` owns ClientHello parse/rebuild, SNI/ALPN/`supported_versions`, and exact SNI restoration.
- TLS versions 1.1/1.2/1.3 are considered camouflage-eligible; older/unknown versions go to `full`.

### Configuration and logging

- JSON only, strict (`DisallowUnknownFields`, no trailing data), durations are Go strings (`"10s"`). Unknown keys fail startup.
- Client JSON: `listen`, `server`, `user`, `password`, `mode`, `tls_mode`, `mask_domain`, `server_name`, `pin`, `insecure`, `timeout`, `sniff_ports`, `sniff_timeout`, `sniff_cache_size`, `sniff_cache_ttl`, `log_level`, `log_format`.
- Server JSON: `listen`, `users` (object `name: password`), `password`, `cert`, `key`, `server_name`, `mask_domain`, `fallback`, `timeout`, `log_level`, `log_format`.
- `cmd/*/main.go` contain the JSON structs and pre-filled defaults. The CLI (Kong) parses only the config path.
- Logs use `log/slog` (`internal/logging`), text or JSON. Debug logs include `user`, `target`, `transport`, and sniff-cache hits.

## Pitfalls

- Do not clear the full-mode deadline before `wire.ReadSetup`; the deadline must cover both the TLS handshake and the setup read, otherwise a client can hold the goroutine open indefinitely.
- The sniff cache is a decision cache, not a frame cache. A sni/obfs cache hit still has to read and parse the ClientHello to build the first frame.
- `hello.Marshal` must reproduce a parsed record exactly; the sni self-check and the end-to-end TLS transcript depend on it.
- Config schema changes are breaking because JSON decoding is strict; update `cmd/*/main.go`, defaults, and README together.

## Where to change what

- Add/remove a transport: `client.open` + `startCamouflage`/`build*`, `server.handle`, `internal/wire`, e2e tests, README.
- Change wire bytes/framing: `internal/wire` + `internal/client` frame builders + `internal/server` parsers + `internal/wire` tests + e2e.
- Add a config option: `cmd/ttc-client/main.go` or `cmd/ttc-server/main.go` struct + defaults + the corresponding `client.Config`/`server.Config` + README.
- Change sniff behavior: `client.open`, `sniff`, `clientReader`, `sniffCache`; keep `TestSniffTimeoutDoesNotPoisonTunnel` and the cache tests passing.
- User-facing documentation is Chinese in `README.md`; keep it in sync with config/CLI changes.
