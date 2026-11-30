//! Ookla's official Speedtest CLI (`speedtest --format=json`) against one fixed server,
//! so every agent measures against the same neutral server. Runs the external program
//! like iperf3. Only the numbers and the server are kept: the CLI also reports the ISP
//! name, the public IP and a result link, which would undo the anonymisation.

use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

use netprobe_core::model::{SpeedtestData, SpeedtestDirection};
use netprobe_core::stats::round2;
use serde_json::Value;
use tokio::process::Command;

use crate::iperf::resolve_binary;

#[derive(Debug, Clone)]
pub struct Params {
    pub binary: String,
    /// `None` lets Ookla pick a server.
    pub server_id: Option<u32>,
    pub accept_license: bool,
    pub timeout: Duration,
    /// HOME for the CLI, which keeps its settings there (the service account's own home
    /// is not writable).
    pub home: Option<PathBuf>,
}

#[cfg(target_os = "macos")]
const INSTALL_HINT: &str = "brew install teamookla/speedtest/speedtest";
// Ookla publishes static Linux builds for x86_64, aarch64, armhf and armel, none for MIPS
#[cfg(not(target_os = "macos"))]
const INSTALL_HINT: &str = "download Ookla's Linux build from https://www.speedtest.net/apps/cli and put `speedtest` in /usr/bin (there is none for MIPS: use [iperf] there)";

pub const LICENSE_NOT_ACCEPTED: &str = "Ookla licence not accepted: run `speedtest` once to read its terms, then set accept_license = true under [ookla]";

pub async fn run(p: &Params) -> SpeedtestData {
    let mut data = SpeedtestData {
        server_id: p.server_id,
        ..Default::default()
    };
    if !p.accept_license {
        data.error = Some(LICENSE_NOT_ACCEPTED.into());
        return data;
    }
    let Some(binary) = resolve_binary(&p.binary) else {
        data.error = Some(format!("Ookla Speedtest CLI not installed (looked for `{}`): {INSTALL_HINT}", p.binary));
        return data;
    };

    let mut cmd = Command::new(&binary);
    cmd.args([
        "--format=json",
        "--progress=no",
        "--accept-license",
        "--accept-gdpr",
    ]);
    if let Some(id) = p.server_id {
        cmd.arg(format!("--server-id={id}"));
    }
    if let Some(home) = &p.home {
        cmd.env("HOME", home);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let started = Instant::now();
    let out = match tokio::time::timeout(p.timeout, cmd.output()).await {
        Err(_) => {
            data.error = Some(format!("no result after {} s", p.timeout.as_secs()));
            return data;
        }
        Ok(Err(e)) => {
            data.error = Some(format!("cannot run {}: {e}", binary.display()));
            return data;
        }
        Ok(Ok(out)) => out,
    };
    data.duration_s = round2(started.elapsed().as_secs_f64());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    match find_result(&stdout) {
        Some(json) => parse(&json, &mut data),
        None => data.error = Some(failure(out.status, &stdout, &stderr)),
    }
    data
}

/// The `{"type":"result", …}` object: the whole output, or one of its lines.
fn find_result(stdout: &str) -> Option<Value> {
    let is_result = |v: &Value| v.get("type").and_then(Value::as_str) == Some("result");
    if let Ok(v) = serde_json::from_str::<Value>(stdout.trim())
        && is_result(&v)
    {
        return Some(v);
    }
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(is_result)
}

fn parse(json: &Value, d: &mut SpeedtestData) {
    let text = |v: &Value, k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let num = |v: &Value, k: &str| v.get(k).and_then(Value::as_f64).map(round2);
    let server = &json["server"];
    d.server_id = server
        .get("id")
        .and_then(Value::as_u64)
        .and_then(|x| u32::try_from(x).ok())
        .or(d.server_id);
    d.server_name = text(server, "name");
    d.server_location = text(server, "location");
    d.server_country = text(server, "country");
    d.server_host = text(server, "host");
    d.idle_latency_ms = num(&json["ping"], "latency");
    d.idle_jitter_ms = num(&json["ping"], "jitter");
    d.packet_loss_pct = num(json, "packetLoss");
    d.download = direction(&json["download"]);
    d.upload = direction(&json["upload"]);
    d.bytes_total = d.download.map_or(0, |x| x.bytes) + d.upload.map_or(0, |x| x.bytes);
    if d.download.is_none() && d.upload.is_none() {
        d.error = Some("Speedtest result has no download or upload".into());
    }
}

/// `bandwidth` is in bytes per second and `elapsed` in milliseconds.
fn direction(v: &Value) -> Option<SpeedtestDirection> {
    let bandwidth = v.get("bandwidth")?.as_f64()?;
    let latency = &v["latency"];
    Some(SpeedtestDirection {
        mbps: round2(bandwidth * 8.0 / 1e6),
        bytes: v.get("bytes").and_then(Value::as_u64).unwrap_or(0),
        duration_s: round2(v.get("elapsed").and_then(Value::as_f64).unwrap_or(0.0) / 1000.0),
        loaded_latency_ms: latency.get("iqm").and_then(Value::as_f64).map(round2),
        loaded_jitter_ms: latency.get("jitter").and_then(Value::as_f64).map(round2),
    })
}

/// Why there is no result: Ookla logs errors as JSON lines on stderr.
fn failure(status: ExitStatus, stdout: &str, stderr: &str) -> String {
    let all = format!("{stderr}\n{stdout}");
    // Python's speedtest-cli also installs a `speedtest` command; argparse rejects Ookla's flags
    if all.contains("unrecognized arguments") {
        return "this `speedtest` is not Ookla's CLI (Homebrew's speedtest-cli installs a different program with the same name)".into();
    }
    let logged = all
        .lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v.get("level").and_then(Value::as_str) == Some("error"))
        .find_map(|v| v.get("message").and_then(Value::as_str).map(str::to_string));
    let detail = logged.or_else(|| {
        all.lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_string)
    });
    format!(
        "speedtest exited with {status}: {}",
        detail.unwrap_or_else(|| "no output".into())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Value {
        json!({
            "type": "result",
            "timestamp": "2026-11-29T10:00:00Z",
            "ping": { "jitter": 1.234, "latency": 18.567, "low": 17.1, "high": 21.9 },
            "download": { "bandwidth": 11_250_000, "bytes": 120_000_000u64, "elapsed": 10_512,
                          "latency": { "iqm": 45.678, "low": 20.0, "high": 230.0, "jitter": 6.5 } },
            "upload": { "bandwidth": 5_000_000, "bytes": 52_000_000u64, "elapsed": 10_101,
                        "latency": { "iqm": 60.1, "low": 22.0, "high": 300.0, "jitter": 9.25 } },
            "packetLoss": 0.5,
            "isp": "Some ISP",
            "interface": { "internalIp": "192.168.1.20", "externalIp": "203.0.113.7", "macAddr": "AA:BB:CC:DD:EE:FF" },
            "server": { "id": 22105, "host": "speedtest.example.iq", "port": 8080, "name": "Example Net",
                        "location": "Baghdad", "country": "Iraq", "ip": "198.51.100.4" },
            "result": { "id": "abc", "url": "https://www.speedtest.net/result/c/abc", "persisted": true }
        })
    }

    #[test]
    fn parses_a_result_without_keeping_identifying_fields() {
        let mut d = SpeedtestData::default();
        parse(&sample(), &mut d);
        assert_eq!(d.server_id, Some(22105));
        assert_eq!(d.server_name.as_deref(), Some("Example Net"));
        assert_eq!(d.server_location.as_deref(), Some("Baghdad"));
        assert_eq!(
            (d.idle_latency_ms, d.idle_jitter_ms, d.packet_loss_pct),
            (Some(18.57), Some(1.23), Some(0.5))
        );
        let dl = d.download.unwrap();
        assert_eq!(
            (dl.mbps, dl.bytes, dl.duration_s, dl.loaded_latency_ms),
            (90.0, 120_000_000, 10.51, Some(45.68))
        );
        assert_eq!(d.upload.unwrap().mbps, 40.0);
        assert_eq!(d.bytes_total, 172_000_000);
        assert!(d.error.is_none());
        let stored = serde_json::to_string(&d).unwrap();
        for secret in [
            "203.0.113.7",
            "192.168.1.20",
            "Some ISP",
            "speedtest.net/result",
            "AA:BB",
        ] {
            assert!(!stored.contains(secret), "{secret} must not be stored");
        }
    }

    #[test]
    fn finds_the_result_among_log_lines() {
        let out = format!(
            "{}\n{}\n",
            json!({"type": "log", "message": "hi"}),
            sample()
        );
        assert_eq!(find_result(&out).unwrap()["server"]["id"], 22105);
        assert!(find_result("not json").is_none());
    }

    #[test]
    fn explains_failures() {
        use std::os::unix::process::ExitStatusExt;
        let status = ExitStatus::from_raw(2 << 8);
        let stderr = r#"{"type":"log","timestamp":"2026-11-29T10:00:00Z","message":"Configuration - Couldn't resolve host name (HostNotFoundException)","level":"error"}"#;
        assert!(failure(status, "", stderr).contains("Couldn't resolve host name"));
        let python = "usage: speedtest [-h]\nspeedtest: error: unrecognized arguments: --format=json --progress=no";
        assert!(failure(status, "", python).contains("not Ookla's CLI"));
        assert!(failure(status, "", "").contains("no output"));
    }

    #[tokio::test]
    async fn refuses_to_run_until_the_licence_is_accepted() {
        let p = Params {
            binary: "speedtest".into(),
            server_id: Some(1),
            accept_license: false,
            timeout: Duration::from_secs(1),
            home: None,
        };
        let d = run(&p).await;
        assert_eq!(d.error.as_deref(), Some(LICENSE_NOT_ACCEPTED));
        assert_eq!(d.server_id, Some(1));
    }

    #[tokio::test]
    async fn missing_program_is_recorded() {
        let p = Params {
            binary: "/nonexistent/speedtest".into(),
            server_id: None,
            accept_license: true,
            timeout: Duration::from_secs(1),
            home: None,
        };
        assert!(run(&p).await.error.unwrap().contains("not installed"));
    }
}
