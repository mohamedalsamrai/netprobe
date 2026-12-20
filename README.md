# netprobe

A Rust background service that measures network quality on a schedule and stores the results locally. It runs on macOS and Windows (10 version 1703 or later, and Windows Server 2019 or later).

## Build

```sh
cargo build --release          # binary: target/release/netprobe (about 3 MB)
cargo test                     # formula, storage and probe tests
```

For Windows, build on Windows with the MSVC toolchain (`cargo build --release` gives `target\release\netprobe.exe`), or cross-compile from macOS or Linux with MinGW:

```sh
rustup target add x86_64-pc-windows-gnu
sudo apt install gcc-mingw-w64-x86-64           # macOS: brew install mingw-w64
cargo build --release --target x86_64-pc-windows-gnu
# binary: target/x86_64-pc-windows-gnu/release/netprobe.exe (about 4 MB, needs only system DLLs)
```

## Usage

```sh
# Quick check, nothing stored (skips the speed test)
netprobe once --quick

# Every probe once, with a data cap for the speed test
netprobe once --probes speedtest          # Ookla speed test only
netprobe once --probes throughput --cap-mb 50   # Cloudflare speed test with a data cap
netprobe once --probes latency,dns --json

# Install as a service that starts at every boot (LaunchDaemon)
sudo ./target/release/netprobe install

# Current state, latest results and history
netprobe status
netprobe history --probe throughput --since 7d
netprobe history --hourly --probe latency --since 30d

# Remove (measurements are kept unless you pass --purge)
sudo netprobe uninstall
sudo netprobe uninstall --purge
```

## Windows

Open PowerShell with "Run as administrator" in the folder that has `netprobe.exe`:

```powershell
.\netprobe.exe once --quick          # quick check, nothing stored
.\netprobe.exe install               # copies itself to Program Files and starts the service
netprobe status                      # after install, from any terminal (Program Files is not on PATH: use the full path or add it)
Restart-Service netprobe             # after editing the config
.\netprobe.exe set-token             # paste the token, press Enter
.\netprobe.exe uninstall             # add --purge to delete the measurements too
```

| What | Path |
| --- | --- |
| Binary | `C:\Program Files\netprobe\netprobe.exe` |
| Service | `netprobe` (Services app, or `Get-Service netprobe`) |
| Config | `C:\ProgramData\netprobe\config.toml` |
| Database | `C:\ProgramData\netprobe\netprobe.db` |
| Log | `C:\ProgramData\netprobe\logs\netprobe.log` |
| iperf3 and speedtest | `C:\ProgramData\netprobe\bin\iperf3.exe`, `speedtest.exe` |

The service starts with every boot and restarts 10 s after a failure. It runs as Windows' built-in `LocalService` account, the least privileged account a service can have, with its own service SID (`NT SERVICE\netprobe`). That SID is the only account besides SYSTEM and administrators that can write the data folder or read `upload-token`; everyone can read the results, so `netprobe status` works without administrator rights. The config and the `bin` folder are read-only for the service, as the root-owned config is on macOS.

Put Ookla's `speedtest.exe` (from speedtest.net/apps/cli) and an `iperf3.exe` build in `C:\ProgramData\netprobe\bin`. Programs next to `netprobe.exe`, on the system PATH and in Chocolatey's `bin` folder are found too. Run `speedtest.exe` once yourself to read Ookla's terms before setting `accept_license = true`.

What differs from macOS:

- **Ping** uses Windows' ICMP API (`IcmpSendEcho`), which any account may use. Duplicate replies cannot be seen through it, so `duplicates` is always 0.
- **The TCP fallback** (when ICMP gets no answer) times connections that succeed. A refused connection is left out on Windows, because Windows sends the SYN again twice after an RST and reports the refusal only after about 2 s.
- **Upload retransmissions** come from `SIO_TCP_INFO` on our own sockets. Windows counts retransmitted bytes, not packets, so on Windows the rate is retransmitted bytes ÷ bytes sent.
- **The system-wide retransmission rate** is available on Windows (IPv4 counters from `GetTcpStatisticsEx`, readable without administrator rights). IPv6 traffic is not included.
- **Metered** means Windows' own setting (Settings → Network → Metered connection, or a cellular data plan), or a cellular adapter.
- **Network id** hashes the gateway's MAC from the neighbour (ARP) table, as on macOS. The interface is reported by its Windows name, e.g. `Wi-Fi` or `Ethernet`.

## Files after install (macOS)

| What | Path |
| --- | --- |
| Binary | `/usr/local/bin/netprobe` |
| Service | `/Library/LaunchDaemons/com.netprobe.agent.plist` |
| Config | `/Library/Application Support/netprobe/config.toml` |
| Database | `/Library/Application Support/netprobe/netprobe.db` |
| Log | `/Library/Logs/netprobe/netprobe.log` |

The service runs as a dedicated hidden account (`_netprobe`), not as root. After editing the config, restart it with
`sudo launchctl kickstart -k system/com.netprobe.agent`. To see the full default config with comments, run `netprobe config --default`.

## The 13 metrics

| Probe | Metrics | How |
| --- | --- | --- |
| latency (every 5 min, 50 probes at 0.2 s) | RTT, Jitter, Packet Loss | Unprivileged ICMP to 1.1.1.1, 8.8.8.8 and your own server (`"server"` = the `[iperf] server`, so its address stays out of the repo), with TCP connect timing as a fallback |
| dns (every 5 min) | DNS Resolution Time, DNS Failure Rate | Direct queries to each resolver (a cached name plus a random name under sslip.io), plus getaddrinfo |
| connection (every 5 min) | TCP Connect, TLS Handshake, TTFB | hyper + rustls, with each phase timed |
| speed test (every 1 h ± 5 min) | Download/Upload Speed, Download/Upload Latency, Packet Loss | Ookla's Speedtest CLI against one fixed server (`engine = "ookla"`, the default); or Cloudflare speed.cloudflare.com with 4 to 16 streams and retransmission rates (`engine = "cloudflare"`) |

- **Upload retransmissions** come from `TCP_CONNECTION_INFO` on our own sockets.
- **Download retransmissions** come from the `server-timing: cfL4` header, where Cloudflare reports its server-side TCP counters.
- **The system-wide retransmission rate** is not available: macOS 26 hides those counters from processes that are not root, and the service runs as `_netprobe`.

## One test at a time

Every test (ping, DNS, TCP/TLS/TTFB, speed test, iperf3) takes a shared lock while it runs, so tests never overlap and one test's traffic never shows up in another's numbers. For example, a ping is never measured over a link that a speed test is filling. A test that finds the lock taken waits its turn in arrival order. It is delayed, never skipped. The heartbeat stays outside the lock so it is always on time. With `NETPROBE_LOG=netprobe=debug` the log shows each wait.

## Heartbeat

Every 5 minutes (`[heartbeat] interval_secs`) the agent stores a `heartbeat` record: agent uptime, system uptime and whether the internet answered at that moment. Heartbeats start right away, even while the network is down. A gap with no heartbeats means the agent was off. Heartbeats with `internet: false` mean the agent was running but the line was down. `netprobe status` shows the last heartbeat and how many were written in 24 hours, and `netprobe history --probe heartbeat` lists them.

## iperf3 (own server)

Every 3 hours the agent runs `iperf3 -J` against your own server: TCP, 10 s per direction, 4 parallel streams, upload and then download (`-R`). It needs the `iperf3` program on the agent (`brew install iperf3`); Homebrew's folders are searched even though launchd gives services a short PATH. If iperf3 is missing or the server cannot be reached, the failed test is stored with the error.

Each agent needs its own port, because an iperf3 server runs one test at a time, and its own `slot`. Tests start `slot × slot_minutes` after each 3-hour boundary in UTC (slot 0 at 00:00, 03:00, …; slot 2 at 00:10, 03:10, …), so agents sharing a server take turns. If the server is still busy, the agent retries up to 3 times, a minute apart. Both iperf3 and the speed test count toward the same daily data budget.

```toml
[iperf]
server = "your.server"   # empty = off
port = 5203
slot = 2
```

On the server (Debian/Ubuntu), one listener per agent port:

```sh
sudo apt install -y iperf3
sudo systemctl enable --now iperf3@5201 iperf3@5202 iperf3@5203 iperf3@5204 iperf3@5205
sudo ufw allow 5201:5205/tcp
```

Try it once with `netprobe once --probes iperf`. The server's own bandwidth caps the result, so it must be faster than the fastest plan you test.

## Ookla speed test

The scheduled speed test runs Ookla's official Speedtest CLI (`speedtest --format=json`), so every agent can measure against **the same neutral server**, not one hosted by an ISP under test. Install it and pick the server once:

```sh
brew install teamookla/speedtest/speedtest   # Ookla's CLI (not Homebrew's speedtest-cli, a different program)
speedtest                                    # prints Ookla's licence and privacy terms; accept to continue
speedtest -L                                 # nearby servers and their ids
```

```toml
[ookla]
server_id = 12345        # the same id on every agent
accept_license = true    # you have read and accepted Ookla's terms
```

Until `accept_license = true`, each scheduled test is stored as failed with the reason. Ookla's test cannot be stopped at a byte limit, so it only starts while at least `per_test_cap_mb` of the daily budget is left. Records are stored with `probe = "speedtest"`; Cloudflare results stay `probe = "throughput"`.

## Uploading to the backend

The agent sends its records to the ISP Benchmark backend in batches (`POST /api/agent/records`). A record is marked as sent only after the backend answers 201 and lists it; until then it stays in the local database and is retried every `interval_secs`. Records not yet uploaded are kept for `keep_unsent_days` (30) instead of the usual 7, so a long outage or a power cut loses nothing. Each upload takes the same lock as the tests, so it never shares the link with a measurement. Heartbeats report how many records are waiting (`buffered_count`).

```toml
[upload]
url = "https://isp.example.edu/api/agent/records"
```

The token comes from the dashboard (Admin → Issue token) and is kept out of `config.toml`, which every user can read:

```sh
sudo netprobe set-token          # paste the token, press Enter; stored in upload-token, readable only by _netprobe
```

The first upload binds the token to this installation; `netprobe status` shows how many records are waiting and the last success or error.

## Clock check

Right after the network comes up, and every `check_minutes` (60) after that, the agent compares the system clock with NTP (`time.apple.com`, then `time.cloudflare.com`, then `pool.ntp.org`; over HTTPS from Cloudflare if UDP 123 is blocked). Every record carries `clock_synced`: false until the first check has confirmed the clock, and false while it is off by more than `max_offset_ms` (1000). The clock itself is never changed. `netprobe status` shows the last offset.

## Speed test rules

- Postponed on metered connections (Personal Hotspot, cellular, Low Data Mode; on Windows, connections set as metered) and on battery power, with a retry every 30 minutes.
- Capped at 300 MB per test (Cloudflare; Ookla needs that much budget left before it starts) and 4 GB per rolling 24 hours. On a capped 4G plan set `interval_hours = 3.0` and lower `daily_cap_mb`.
- Before each speed test and iperf3 test the link is watched for 10 s (`busy_check_secs`). It counts as busy when other traffic is above 10% of the last result (`busy_threshold_pct`) and above 1 Mbps. The 1 Mbps minimum, which is also the limit when there is no earlier result, decides for results under 10 Mbps: otherwise one very slow result would flag the next test because of ordinary background traffic. A busy speed test is postponed by 10 minutes, up to 3 times; after that it runs anyway. iperf3 is never postponed, because that would move it off its slot. In both cases a test that ran on a busy link is flagged `link_busy`, so analysis can leave it out.
- The check sees only the agent machine's own traffic, not other devices behind the same router (a phone streaming video, for example). Use a machine dedicated to measurement, on a router with no other heavy use, and list this as a limitation in the results.
- Never runs within 10 minutes of boot.
- The schedule carries over across restarts, so restarting the service does not trigger a new test.

## Privacy

netprobe does not read user traffic. The network identifier is a salted hash of the gateway's MAC address. From Cloudflare's responses it keeps only the data center name (`colo`). From Ookla's result it keeps the numbers and the server, not the ISP name, the public IP or the result link. It does not store your IP address or location. Records are uploaded only when `[upload] url` is set, and only to that address.
