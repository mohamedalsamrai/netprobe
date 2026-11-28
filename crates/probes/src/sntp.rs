//! How far the system clock is from true time: one SNTP request (RFC 4330) over UDP 123,
//! or, where that port is blocked, the millisecond timestamp in Cloudflare's HTTPS trace.
//! Needs no privileges and never changes the clock.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow, ensure};
use rustls::ClientConfig;
use tokio::net::UdpSocket;

use crate::http::{self, Method};

/// Seconds from the NTP epoch (1900) to the Unix epoch (1970).
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;
const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";

#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    /// System clock minus true time: positive when the clock is ahead.
    pub offset_ms: f64,
    pub delay_ms: f64,
    pub source: String,
}

pub async fn query(server: &str, timeout: Duration) -> anyhow::Result<Sample> {
    tokio::time::timeout(timeout, query_inner(server)).await.map_err(|_| anyhow!("{server}: no answer"))?
}

async fn query_inner(server: &str) -> anyhow::Result<Sample> {
    let addr = tokio::net::lookup_host((server, 123)).await?.find(|a| a.is_ipv4()).context("no IPv4 address")?;
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(addr).await?;
    let mut req = [0u8; 48];
    req[0] = 0b00_100_011; // leap 0, version 4, mode 3 (client)
    let t1 = ntp_now();
    req[40..48].copy_from_slice(&t1.to_be_bytes());
    sock.send(&req).await?;
    let mut buf = [0u8; 128];
    let n = sock.recv(&mut buf).await?;
    let t4 = ntp_now();
    let (offset_ms, delay_ms) = parse(&buf[..n], t1, t4)?;
    Ok(Sample { offset_ms, delay_ms, source: server.to_string() })
}

/// Offset and round-trip delay in ms from a server reply; `t1`/`t4` are when the request
/// left and the reply arrived, as NTP timestamps of the local clock.
fn parse(p: &[u8], t1: u64, t4: u64) -> anyhow::Result<(f64, f64)> {
    ensure!(p.len() >= 48, "short reply");
    let (leap, mode, stratum) = (p[0] >> 6, p[0] & 0b111, p[1]);
    ensure!(mode == 4, "not a server reply");
    ensure!(leap != 3 && (1..16).contains(&stratum), "the server's own clock is not synchronised");
    let ts = |i: usize| u64::from_be_bytes(p[i..i + 8].try_into().expect("8 bytes"));
    // the server echoes our transmit time: a reply to someone else's request is ignored
    ensure!(ts(24) == t1, "reply does not match the request");
    let (t2, t3) = (ts(32), ts(40));
    let secs = |a: u64, b: u64| (i128::from(a) - i128::from(b)) as f64 / 4_294_967_296.0;
    // the clock's error is minus the usual NTP offset (which is the correction to apply)
    let offset = -(secs(t2, t1) + secs(t3, t4)) / 2.0;
    let delay = secs(t4, t1) - secs(t3, t2);
    Ok((offset * 1000.0, delay * 1000.0))
}

/// The local clock as a 64-bit NTP timestamp (32.32 fixed point).
fn ntp_now() -> u64 {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    ((d.as_secs() + NTP_UNIX_OFFSET) << 32) | ((u64::from(d.subsec_nanos()) << 32) / 1_000_000_000)
}

/// Fallback over HTTPS: Cloudflare's trace page reports its time as `ts=<unix seconds>`.
pub async fn https_trace(tls: &Arc<ClientConfig>, timeout: Duration) -> anyhow::Result<Sample> {
    let sent = unix_seconds();
    let resp = http::send(Method::GET, TRACE_URL, &[], Vec::new(), tls, timeout).await?;
    let received = unix_seconds();
    ensure!(resp.status == 200, "HTTP {}", resp.status);
    let server = trace_ts(&String::from_utf8_lossy(&resp.body)).context("no ts= in the trace")?;
    Ok(Sample {
        offset_ms: ((sent + received) / 2.0 - server) * 1000.0,
        delay_ms: (received - sent) * 1000.0,
        source: "www.cloudflare.com (https)".into(),
    })
}

fn trace_ts(body: &str) -> Option<f64> {
    body.lines().find_map(|l| l.strip_prefix("ts=")).and_then(|v| v.trim().parse().ok())
}

fn unix_seconds() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ntp(secs: f64) -> u64 {
        let whole = secs.floor();
        ((whole as u64 + NTP_UNIX_OFFSET) << 32) | (((secs - whole) * 4_294_967_296.0) as u64)
    }

    fn reply(t1: u64, t2: u64, t3: u64) -> [u8; 48] {
        let mut p = [0u8; 48];
        p[0] = 0b00_100_100; // leap 0, version 4, mode 4 (server)
        p[1] = 2;
        p[24..32].copy_from_slice(&t1.to_be_bytes());
        p[32..40].copy_from_slice(&t2.to_be_bytes());
        p[40..48].copy_from_slice(&t3.to_be_bytes());
        p
    }

    #[test]
    fn a_clock_two_seconds_ahead() {
        // true time 1000.0 → 1000.1 on the wire; the local clock reads 2 s more
        let (t1, t4) = (ntp(1002.0), ntp(1002.1));
        let (t2, t3) = (ntp(1000.05), ntp(1000.05));
        let (offset, delay) = parse(&reply(t1, t2, t3), t1, t4).unwrap();
        assert!((offset - 2000.0).abs() < 0.01, "{offset}");
        assert!((delay - 100.0).abs() < 0.01, "{delay}");
    }

    #[test]
    fn rejects_replies_that_cannot_be_trusted() {
        let (t1, t4) = (ntp(10.0), ntp(10.1));
        let good = reply(t1, ntp(10.05), ntp(10.05));
        assert!(parse(&good[..40], t1, t4).is_err(), "short");
        let mut other = good;
        other[24] ^= 1;
        assert!(parse(&other, t1, t4).unwrap_err().to_string().contains("does not match"));
        let mut unsynced = good;
        unsynced[0] |= 0b11 << 6;
        assert!(parse(&unsynced, t1, t4).is_err());
        let mut client = good;
        client[0] = 0b00_100_011;
        assert!(parse(&client, t1, t4).is_err());
    }

    #[test]
    fn reads_the_trace_timestamp() {
        let body = "fl=12f\nh=www.cloudflare.com\nts=1764380000.123\nvisit_scheme=https\n";
        assert_eq!(trace_ts(body), Some(1_764_380_000.123));
        assert_eq!(trace_ts("h=x\n"), None);
    }
}
