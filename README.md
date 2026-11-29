# NetLens

**See which servers the devices on your network talk to — without installing anything on them.**

NetLens turns a Windows laptop into a transparent observation point. Turn on the
laptop's Mobile Hotspot, connect a phone (or any device) to it, and NetLens
reports in real time which hosts the device connects to, over which protocol,
and how much data goes each way.

```text
09:30:00.000  DEVICE Demo-iPhone      192.168.137.45 02:00:00:00:00:45
09:30:00.218  DNS    Demo-iPhone         www.example.com A -> 203.0.113.10
09:30:00.224  OPEN   Demo-iPhone      -> www.example.com  [203.0.113.10:443 TCP tls h2 http/1.1]
09:30:02.259  CLOSE  Demo-iPhone      -> www.example.com  2.0s  out 2.0 KB  in 45.6 KB  (fin)
09:30:02.265  OPEN   Demo-iPhone      -> tracker.example.org  [192.0.2.50:443 TCP tls http/1.1]
09:30:02.771  CLOSE  Demo-iPhone      -> tracker.example.org  510ms  out 4.9 KB  in 774 B  (fin)
09:30:02.815  OPEN   Demo-iPhone      -> video.example.com  [198.51.100.30:443 UDP quic]
```

*(Output of `netlens -r testdata/sample.pcap`, a synthetic capture shipped with the repository.)*

Everything is also stored in SQLite and explorable in a **live dashboard** at
<http://localhost:8080>: traffic over time, top destinations, open connections
updating every second, connection history and DNS lookups, per device and per
time range, in light and dark mode.

## How it works

```text
 Phone ──Wi-Fi──► [ Laptop: Mobile Hotspot ] ──Wi-Fi──► Home router ──► Internet
                         │
                  NetLens captures here, on the hotspot adapter,
                  before NAT hides which device sent each packet
```

NetLens never decrypts traffic. It reads the metadata every network can see:

| Signal | What it reveals |
|---|---|
| **DNS** queries and answers | which host name a device resolved before connecting |
| **TLS ClientHello** (SNI, ALPN) | the host name of an HTTPS connection, reassembled across TCP segments |
| **HTTP/1.x** request headers | the `Host` of clear-text web requests |
| **DHCP** requests | the device's name, e.g. `Johns-iPhone` |
| Flow accounting | packets and bytes per direction, duration, how the connection ended |

Packets go through a small pipeline: **capture → decode → flow tracking →
protocol analysis → events → terminal / SQLite / dashboard**. See [docs/architecture.md](docs/architecture.md)
for the design.

## Quick start (Windows)

1. Install [Npcap](https://npcap.com) (keep *WinPcap API-compatible mode* checked).
2. Turn on **Settings → Network & internet → Mobile hotspot** and connect your phone to it.
3. Run in a terminal:

   ```powershell
   netlens.exe -list     # the hotspot adapter is marked with *
   netlens.exe           # capture on the hotspot (-i auto)
   ```

Open <http://localhost:8080> for the dashboard. History is kept in
`%AppData%\NetLens\netlens.db` (30 days by default).

A step-by-step guide in Vietnamese, including the iPhone settings that matter, is in
[docs/getting-started.vi.md](docs/getting-started.vi.md).

Try it without a hotspot on the bundled capture:

```bash
go run ./cmd/netlens -r testdata/sample.pcap
go run ./cmd/netlens -r testdata/sample.pcap -json   # JSON Lines for other tools
go run ./cmd/netlens -r testdata/sample.pcap -web 127.0.0.1:8080   # explore it in the dashboard
```

By default the output is compact: a destination is announced once per device,
only connections that moved real data print a CLOSE line, and a "top
destinations" table is printed when you stop with Ctrl+C. Use `-v` for the full
firehose, or `-device` / `-host` to follow one device or site.

### Flags

| Flag | Meaning |
|---|---|
| `-i auto\|<name>` | interface to capture from; `auto` picks the Windows Mobile Hotspot adapter |
| `-r file` | analyze a pcap/pcapng file (e.g. saved by Wireshark) instead of capturing |
| `-list` | list interfaces |
| `-json` | print events as JSON Lines |
| `-web addr` | dashboard address (default `127.0.0.1:8080`); `-web ""` turns the dashboard and history off. With `-r` the dashboard starts only if you pass `-web` |
| `-db file` | history database (default: user config folder; in memory with `-r`) |
| `-retain-days n` | delete history older than `n` days (default 30, `0` keeps everything) |
| `-q` | no terminal output (handy with the dashboard) |
| `-device text` | only print one device (substring of its name, IP or MAC) |
| `-host text` | only print destinations whose host name or IP contains the text |
| `-dns` | also print DNS lookups (hidden by default) |
| `-min-bytes n` | hide the CLOSE line of connections that moved fewer than `n` bytes (default 10240; `0` shows all) |
| `-v` | show everything: every connection, DNS lookups, local service traffic (mDNS, DHCP, multicast) |
| `-gateway ip` | this machine's address on the monitored network (excluded from devices) |

Live capture is supported on Windows (Npcap) and Linux (AF_PACKET, needs root or
`CAP_NET_RAW`); any platform can read capture files.

## Dashboard and API

The dashboard is a [Preact](https://preactjs.com) single-page app embedded in the
binary (no Node.js needed to build or run NetLens). It talks to a small
read-only API:

| Endpoint | Returns |
|---|---|
| `GET /api/info` | version, mode (`live`/`replay`), row counts |
| `GET /api/devices` | devices with traffic totals |
| `GET /api/top` | destinations ranked by traffic |
| `GET /api/flows` | finished connections (search, paging) |
| `GET /api/timeline` | bytes per time bucket (bucket size chosen from the window) |
| `GET /api/dns` | DNS lookups |
| `GET /ws` | WebSocket: a snapshot of open connections every second, plus each event as it happens |

Query parameters: `range=5m|15m|1h|6h|24h|7d|30d|all` (or `from`/`to` in Unix
milliseconds), `device=<ip>`, `host=<text>`, `limit`, `offset`.

Security: the server listens on `127.0.0.1` only, rejects requests whose `Host`
is not a loopback name (DNS-rebinding protection), refuses cross-origin
WebSockets, sends a strict Content-Security-Policy, renders every network-derived
string (host names, device names) as text, and uses parameterized SQL only.
It has **no login**: if you bind it to another address with `-web`, anyone who
can reach it can see your devices' traffic, and NetLens warns you.

## Building

Requires Go 1.25+. No cgo (SQLite is the pure-Go `modernc.org/sqlite`): Windows binaries cross-compile from any OS.

```bash
go build ./cmd/netlens                                    # current platform
GOOS=windows GOARCH=amd64 go build -o netlens.exe ./cmd/netlens
GOOS=linux GOARCH=arm64 go build ./cmd/netlens            # e.g. Raspberry Pi
```

## Testing

```bash
go test -race ./...                                       # unit and end-to-end tests
go test -run '^$' -fuzz FuzzParseClientHello ./internal/proto   # fuzz the TLS parser
go test -run '^$' -bench . ./internal/engine              # throughput
go run ./tools/gen-sample                                 # regenerate testdata/sample.pcap
```

Tests run on synthetic traffic built by [`internal/pcapgen`](internal/pcapgen):
documentation-range addresses (RFC 5737), reserved domains (RFC 2606) and real
ClientHellos produced by Go's `crypto/tls`. **Never commit real captures**: they
contain your personal traffic.

The analysis engine processes about **1.9 million packets per second on one CPU
core** on the sample session (Xeon 2.1 GHz, `BenchmarkEngine`).

## Limits

- HTTPS **content** is not visible, by design: NetLens sees where a device
  connects, not what it says.
- Apps that use encrypted DNS (DoH) or Encrypted Client Hello hide host names;
  such flows are shown by IP address.
- Traffic that does not cross the hotspot (a phone falling back to mobile data,
  iCloud Private Relay) cannot be seen.
- QUIC flows are named from DNS for now; reading the SNI from QUIC Initial
  packets is on the roadmap.

## Roadmap

- [x] **M1** — capture, flow tracking, DNS / TLS SNI / HTTP / DHCP analysis, CLI
- [x] **M2** — SQLite storage, REST + WebSocket API, live web dashboard
- [ ] **M3** — GeoIP/ASN, tracker lists, QUIC SNI, JA4 fingerprints, alerts (new domains, beaconing)
- [ ] **M4** — blocking by domain or device (WinDivert), optional HTTPS inspection
- [ ] **M5** — performance report, packaging, v1.0

## Responsible use

Monitor only networks and devices you own, or whose users have agreed to it.
NetLens is meant to understand your own devices' behavior; it does not and will
not include features for intercepting other people's traffic (e.g. ARP spoofing).

## License

[MIT](LICENSE)
