//! One TOML config file for every platform. Every field has a default, so an empty or
//! partial file is valid.

use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub latency: LatencyConfig,
    pub dns: DnsConfig,
    pub connection: ConnectionConfig,
    pub throughput: ThroughputConfig,
    pub ookla: OoklaConfig,
    pub storage: StorageConfig,
    pub heartbeat: HeartbeatConfig,
    pub iperf: IperfConfig,
    pub clock: ClockConfig,
    pub upload: UploadConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LatencyConfig {
    pub interval_secs: u64,
    pub count: u32,
    pub spacing_ms: u64,
    pub timeout_ms: u64,
    /// IPv4 addresses, "gateway" (the router) or "server" (the `[iperf] server`).
    pub targets: Vec<String>,
}

impl Default for LatencyConfig {
    fn default() -> Self {
        Self {
            interval_secs: 300,
            count: 50,
            spacing_ms: 200,
            timeout_ms: 2000,
            targets: vec!["1.1.1.1".into(), "8.8.8.8".into(), "server".into()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    pub interval_secs: u64,
    pub timeout_ms: u64,
    /// Popular names that resolvers almost always have cached.
    pub cached_names: Vec<String>,
    /// A name that always exists but is never cached; `{rand}` becomes a random label.
    pub uncached_template: String,
    /// Resolvers to test in addition to the ones the OS uses.
    pub extra_resolvers: Vec<String>,
    /// Also time getaddrinfo (what applications actually see).
    pub system_lookup: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            interval_secs: 300,
            timeout_ms: 2000,
            cached_names: vec!["www.google.com".into(), "www.apple.com".into()],
            uncached_template: "{rand}.1.1.1.1.sslip.io".into(),
            extra_resolvers: vec![],
            system_lookup: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionConfig {
    pub interval_secs: u64,
    pub timeout_ms: u64,
    pub targets: Vec<String>,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            interval_secs: 300,
            timeout_ms: 10_000,
            targets: vec![
                "https://www.cloudflare.com/cdn-cgi/trace".into(),
                "https://www.google.com/generate_204".into(),
                "https://www.apple.com/library/test/success.html".into(),
            ],
        }
    }
}

/// Which speed test the scheduled throughput test runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpeedEngine {
    /// Ookla's official Speedtest CLI against a fixed server (`[ookla]`).
    #[default]
    Ookla,
    /// Our own client against speed.cloudflare.com (the Cloudflare keys of `[throughput]`).
    Cloudflare,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ThroughputConfig {
    pub enabled: bool,
    pub engine: SpeedEngine,
    pub interval_hours: f64,
    /// Random offset added to every run (plus or minus) so agents don't line up.
    pub jitter_minutes: u64,
    /// The first test waits at least this long after boot.
    pub boot_delay_minutes: u64,
    pub server: String,
    /// `{bytes}` is replaced with the request size.
    pub download_path: String,
    pub upload_path: String,
    pub download_chunk_mb: u64,
    pub upload_chunk_mb: u64,
    pub max_duration_secs: u64,
    pub initial_streams: u32,
    pub max_streams: u32,
    pub per_test_cap_mb: u64,
    /// Rolling 24 hour budget for speed tests.
    pub daily_cap_mb: u64,
    pub skip_on_metered: bool,
    pub skip_on_battery: bool,
    /// How long the link is watched for other traffic before a speed test or iperf3 test.
    pub busy_check_secs: u64,
    /// Busy when background traffic exceeds this % of the last measured speed.
    pub busy_threshold_pct: f64,
    /// Target for latency under load (IPv4).
    pub latency_target: String,
}

impl Default for ThroughputConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            engine: SpeedEngine::Ookla,
            interval_hours: 1.0,
            jitter_minutes: 5,
            boot_delay_minutes: 10,
            server: "https://speed.cloudflare.com".into(),
            download_path: "/__down?bytes={bytes}".into(),
            upload_path: "/__up".into(),
            download_chunk_mb: 25,
            upload_chunk_mb: 10,
            max_duration_secs: 10,
            initial_streams: 4,
            max_streams: 16,
            per_test_cap_mb: 300,
            daily_cap_mb: 4096,
            skip_on_metered: true,
            skip_on_battery: true,
            busy_check_secs: 10,
            busy_threshold_pct: 10.0,
            latency_target: "1.1.1.1".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OoklaConfig {
    /// Ookla's Speedtest CLI; a bare name is also looked up in Homebrew's folders.
    pub binary: String,
    /// The same neutral server for every agent (`speedtest -L` lists nearby ones);
    /// 0 lets Ookla pick, which is not suitable for the campaign.
    pub server_id: u32,
    /// Ookla's CLI runs only once its licence and privacy terms are accepted. Read them
    /// (running `speedtest` once prints them) and set this to true to accept them.
    pub accept_license: bool,
    pub timeout_secs: u64,
}

impl Default for OoklaConfig {
    fn default() -> Self {
        Self { binary: "speedtest".into(), server_id: 0, accept_license: false, timeout_secs: 120 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    pub raw_retention_days: u32,
    pub hourly_retention_days: u32,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self { raw_retention_days: 7, hourly_retention_days: 90 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HeartbeatConfig {
    pub interval_secs: u64,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self { interval_secs: 300 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IperfConfig {
    pub enabled: bool,
    /// Host or IP of our own iperf3 server; empty turns the test off.
    pub server: String,
    /// One port per agent: an iperf3 server runs one test at a time.
    pub port: u16,
    /// This agent's turn. Tests start at `slot * slot_minutes` past each interval
    /// boundary (UTC), so agents sharing a server never test at the same moment.
    pub slot: u32,
    pub slot_minutes: u64,
    pub interval_hours: f64,
    /// Per direction.
    pub duration_secs: u32,
    pub streams: u32,
    /// The iperf3 program; a bare name is also looked up in Homebrew's folders.
    pub binary: String,
    pub connect_timeout_ms: u64,
    /// When the server is busy with another test, retry this many times.
    pub busy_retries: u32,
    pub busy_retry_secs: u64,
    pub skip_on_metered: bool,
}

impl Default for IperfConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            server: String::new(),
            port: 5201,
            slot: 0,
            slot_minutes: 5,
            interval_hours: 3.0,
            duration_secs: 10,
            streams: 4,
            binary: "iperf3".into(),
            connect_timeout_ms: 5000,
            busy_retries: 3,
            busy_retry_secs: 60,
            skip_on_metered: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClockConfig {
    /// Check the system clock against NTP; records are marked `clock_synced = false` while
    /// it is off or not yet checked. The clock itself is never changed.
    pub enabled: bool,
    /// Asked in order until one answers (SNTP, UDP 123).
    pub servers: Vec<String>,
    pub check_minutes: u64,
    /// A larger difference counts as "not synchronised".
    pub max_offset_ms: u64,
}

impl Default for ClockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            servers: vec!["time.apple.com".into(), "time.cloudflare.com".into(), "pool.ntp.org".into()],
            check_minutes: 60,
            max_offset_ms: 1000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UploadConfig {
    /// The backend's records endpoint, e.g. "https://isp.example.edu/api/agent/records";
    /// empty turns uploading off.
    pub url: String,
    /// File holding the agent's token (`sudo netprobe set-token` writes it); empty means
    /// `upload-token` in the data directory. The token is kept out of this file, which
    /// every user can read.
    pub token_file: String,
    pub interval_secs: u64,
    /// Records per request (the backend accepts up to 10000).
    pub batch_size: usize,
    pub timeout_secs: u64,
    /// Records not uploaded yet are kept this long, past `raw_retention_days`, so an
    /// outage loses nothing.
    pub keep_unsent_days: u32,
}

impl Default for UploadConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            token_file: String::new(),
            interval_secs: 300,
            batch_size: 1000,
            timeout_secs: 60,
            keep_unsent_days: 30,
        }
    }
}

impl Config {
    /// Loads `path`, or returns the defaults when the file does not exist.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).with_context(|| format!("invalid config {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }

    /// The commented config file written by `netprobe install`.
    pub fn default_toml() -> &'static str {
        DEFAULT_TOML
    }
}

const DEFAULT_TOML: &str = r#"# netprobe configuration. Every key is optional; these are the defaults.

[latency]
interval_secs = 300
count = 50              # packets per target per run
spacing_ms = 200
timeout_ms = 2000       # a reply after this is counted as "late"
# "server" is the [iperf] server below; "gateway" (the router) can be added too
targets = ["1.1.1.1", "8.8.8.8", "server"]

[dns]
interval_secs = 300
timeout_ms = 2000
cached_names = ["www.google.com", "www.apple.com"]
# A name that always resolves but is never cached; {rand} becomes a random label.
uncached_template = "{rand}.1.1.1.1.sslip.io"
extra_resolvers = []    # e.g. ["1.1.1.1", "8.8.8.8"] to compare with the ISP resolver
system_lookup = true

[connection]
interval_secs = 300
timeout_ms = 10000
targets = [
  "https://www.cloudflare.com/cdn-cgi/trace",
  "https://www.google.com/generate_204",
  "https://www.apple.com/library/test/success.html",
]

[throughput]
enabled = true
engine = "ookla"         # "ookla" (Speedtest CLI, see [ookla]) or "cloudflare" (server and paths below)
interval_hours = 1.0     # D1: hourly; use 3.0 on capped 4G plans
jitter_minutes = 5
boot_delay_minutes = 10
server = "https://speed.cloudflare.com"
download_path = "/__down?bytes={bytes}"
upload_path = "/__up"
download_chunk_mb = 25
upload_chunk_mb = 10
max_duration_secs = 10  # per direction
initial_streams = 4
max_streams = 16
per_test_cap_mb = 300   # cloudflare stops here; ookla cannot be capped, so this is the budget it must have left
daily_cap_mb = 4096     # rolling 24 hours; 24 hourly tests need about 2-4 GB
skip_on_metered = true  # Personal Hotspot, cellular, Low Data Mode
skip_on_battery = true
busy_check_secs = 10    # watch the link this long before speed tests and iperf3
busy_threshold_pct = 10.0  # busy = other traffic above this % of the last result (at least 1 Mbps); flagged link_busy
latency_target = "1.1.1.1"

[ookla]
binary = "speedtest"    # Ookla's Speedtest CLI: brew install teamookla/speedtest/speedtest
server_id = 0           # the same neutral server for every agent (speedtest -L); 0 = Ookla picks
accept_license = false  # true once you have read and accepted Ookla's licence and privacy terms
timeout_secs = 120

[storage]
raw_retention_days = 7
hourly_retention_days = 90

[heartbeat]
interval_secs = 300     # "agent alive" record, written even while the internet is down

[iperf]
enabled = true
server = ""             # your own iperf3 server; empty = off
port = 5201             # one port per agent
slot = 0                # this agent's turn: starts slot * slot_minutes after each interval (UTC)
slot_minutes = 5
interval_hours = 3.0
duration_secs = 10      # per direction (upload, then download)
streams = 4
binary = "iperf3"
connect_timeout_ms = 5000
busy_retries = 3        # when the server is running another agent's test
busy_retry_secs = 60
skip_on_metered = true

[clock]
enabled = true          # check the clock against NTP; records get clock_synced = false while it is off
servers = ["time.apple.com", "time.cloudflare.com", "pool.ntp.org"]
check_minutes = 60
max_offset_ms = 1000

[upload]
url = ""                # e.g. "https://isp.example.edu/api/agent/records"; empty = off
token_file = ""         # empty = upload-token in the data directory (sudo netprobe set-token writes it)
interval_secs = 300
batch_size = 1000
timeout_secs = 60
keep_unsent_days = 30   # records not uploaded yet outlive raw_retention_days this long
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_toml_matches_defaults() {
        assert_eq!(Config::parse(DEFAULT_TOML).unwrap(), Config::default());
    }

    #[test]
    fn partial_file_keeps_other_defaults() {
        let cfg = Config::parse("[throughput]\ndaily_cap_mb = 200\n").unwrap();
        assert_eq!(cfg.throughput.daily_cap_mb, 200);
        assert_eq!(cfg.throughput.per_test_cap_mb, 300);
        assert_eq!(cfg.latency, LatencyConfig::default());
    }

    #[test]
    fn speed_engine_defaults_to_ookla() {
        let cfg = Config::parse("[ookla]\nserver_id = 22105\naccept_license = true\n").unwrap();
        assert_eq!(cfg.throughput.engine, SpeedEngine::Ookla);
        assert_eq!((cfg.ookla.server_id, cfg.ookla.accept_license, cfg.ookla.binary.as_str()), (22105, true, "speedtest"));
        let cf = Config::parse("[throughput]\nengine = \"cloudflare\"\n").unwrap();
        assert_eq!(cf.throughput.engine, SpeedEngine::Cloudflare);
        assert!(Config::parse("[throughput]\nengine = \"fast\"\n").is_err());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(Config::parse("[latency]\nintervall = 5\n").is_err());
    }
}
