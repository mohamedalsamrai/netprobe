//! Section 6: light probes run continuously, the speed test is gated by data budget,
//! metered networks, battery and background traffic.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netprobe_core::Record;
use netprobe_core::config::SpeedEngine;
use netprobe_core::model::{ProbeData, flag};
use netprobe_storage::{DAY_MS, RecordQuery, Store};
use rand::Rng;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior};

use crate::agent::{Agent, MB};
use crate::report;
use crate::upload;

type SharedStore = Arc<Mutex<Store>>;

const TCP_SYSTEM_INTERVAL: Duration = Duration::from_secs(300);
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(3600);
const NETWORK_WATCH_INTERVAL: Duration = Duration::from_secs(30);
/// Retry delay when the speed test is held back by something likely to change soon.
const SPEEDTEST_RETRY: Duration = Duration::from_secs(30 * 60);
const BUSY_RETRY: Duration = Duration::from_secs(10 * 60);
const BUSY_MAX_POSTPONES: u32 = 3;
/// Background traffic up to this never makes the link busy. Also the threshold when there
/// is no previous test to compare with.
const BUSY_MIN_MBPS: f64 = 1.0;
const MIN_TEST_BUDGET: u64 = 20 * MB;
/// Record kinds of the scheduled speed test, one per engine.
const SPEED_PROBES: [&str; 2] = ["speedtest", "throughput"];

pub async fn run(agent: Arc<Agent>, store: SharedStore, mut shutdown: watch::Receiver<bool>) {
    // started before waiting for the network: heartbeats must keep coming while it is down
    let mut set = JoinSet::new();
    set.spawn(heartbeat_loop(agent.clone(), store.clone(), shutdown.clone()));
    if !wait_for_network(&agent, &mut shutdown).await {
        let _ = tokio::time::timeout(Duration::from_secs(5), set.join_all()).await;
        return;
    }
    tracing::info!("network is up, starting probes");
    // records made before the clock is checked are marked clock_synced = false, so check first
    if agent.cfg.clock.enabled && agent.check_clock().await.is_none() {
        tracing::warn!("could not check the clock yet (no NTP or HTTPS time source answered); retrying hourly");
    }

    let c = &agent.cfg;
    let light = [
        ("latency", c.latency.interval_secs),
        ("dns", c.dns.interval_secs),
        ("connection", c.connection.interval_secs),
    ];
    for (name, secs) in light {
        let (agent, store) = (agent.clone(), store.clone());
        set.spawn(every(Duration::from_secs(secs.max(10)), shutdown.clone(), move || {
            let (agent, store) = (agent.clone(), store.clone());
            async move {
                let records = {
                    let _turn = take_turn(&agent, name).await;
                    match name {
                        "latency" => agent.run_latency().await,
                        "dns" => agent.run_dns().await,
                        _ => agent.run_connection().await,
                    }
                };
                save(&store, &records);
            }
        }));
    }
    set.spawn(throughput_loop(agent.clone(), store.clone(), shutdown.clone()));
    set.spawn(iperf_loop(agent.clone(), store.clone(), shutdown.clone()));
    set.spawn(tcp_system_loop(agent.clone(), store.clone(), shutdown.clone()));
    set.spawn(maintenance_loop(agent.clone(), store.clone(), shutdown.clone()));
    set.spawn(clock_loop(agent.clone(), shutdown.clone()));
    set.spawn(upload_loop(agent.clone(), store.clone(), shutdown.clone()));
    set.spawn(network_watch(agent.clone(), shutdown.clone()));

    stopped(&mut shutdown).await;
    // let in-flight probes finish their writes, but don't hold up launchd for long
    let _ = tokio::time::timeout(Duration::from_secs(5), set.join_all()).await;
}

/// Waits until no other test is running and returns the guard that keeps it that way.
/// Tests queue in arrival order; a waiting test is delayed, never skipped.
pub(crate) async fn take_turn<'a>(agent: &'a Agent, test: &str) -> tokio::sync::MutexGuard<'a, ()> {
    let asked = Instant::now();
    let guard = agent.test_lock.lock().await;
    let waited = asked.elapsed();
    if waited > Duration::from_secs(1) {
        tracing::debug!(test, waited_s = waited.as_secs(), "waited for another test to finish");
    }
    guard
}

/// Waits for a default route and working DNS, backing off from 1 s to 60 s.
async fn wait_for_network(agent: &Agent, shutdown: &mut watch::Receiver<bool>) -> bool {
    let mut delay = Duration::from_secs(1);
    loop {
        let route = agent.platform.default_gateway().is_some();
        let dns = route && tokio::net::lookup_host(("www.apple.com", 443)).await.is_ok();
        if dns {
            return true;
        }
        tracing::info!(route, "waiting for the network");
        if sleep_or_shutdown(delay, shutdown).await {
            return false;
        }
        delay = (delay * 2).min(Duration::from_secs(60));
    }
}

/// Runs `f` every `period`, starting after a random offset so probes don't line up.
async fn every<F, Fut>(period: Duration, mut shutdown: watch::Receiver<bool>, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    let offset = rand::rng().random_range(Duration::ZERO..period.min(Duration::from_secs(20)));
    if sleep_or_shutdown(offset, &mut shutdown).await {
        return;
    }
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = stopped(&mut shutdown) => return,
        }
        f().await;
    }
}

/// Returns true if shutdown was requested while sleeping.
async fn sleep_or_shutdown(d: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(d) => false,
        _ = stopped(shutdown) => true,
    }
}

/// Resolves once shutdown has been requested.
async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|s| *s).await;
}

fn save(store: &SharedStore, records: &[Record]) {
    for r in records {
        tracing::debug!("{}", report::summary_line(r));
    }
    if let Err(e) = store.lock().unwrap().insert_all(records) {
        tracing::error!(error = %e, "could not save results");
    }
}

enum Gate {
    /// `busy` describes background traffic seen just before the test, if any.
    Run { cap: u64, busy: Option<String> },
    Retry { reason: String, after: Duration },
}

async fn throughput_loop(agent: Arc<Agent>, store: SharedStore, mut shutdown: watch::Receiver<bool>) {
    let c = &agent.cfg.throughput;
    if !c.enabled {
        return;
    }
    let interval = Duration::from_secs_f64((c.interval_hours * 3600.0).max(600.0));
    let jitter = Duration::from_secs(c.jitter_minutes * 60);
    let next_slot = || {
        let j = if jitter.is_zero() { 0.0 } else { rand::rng().random_range(-1.0..=1.0) * jitter.as_secs_f64() };
        Instant::now() + Duration::from_secs_f64((interval.as_secs_f64() + j).max(60.0))
    };

    // continue the schedule across restarts, so a crash loop can't burn through data
    let last = store.lock().unwrap().last_ts_ms_of(&SPEED_PROBES).ok().flatten();
    let mut next = match last {
        Some(ts) => {
            let since = Duration::from_millis((now_ms() - ts).max(0) as u64);
            Instant::now() + interval.saturating_sub(since)
        }
        None => Instant::now() + Duration::from_secs(120) + rand::rng().random_range(Duration::ZERO..Duration::from_secs(300)),
    };
    // and never within the first minutes after boot
    let boot_delay = Duration::from_secs(c.boot_delay_minutes * 60);
    if let Some(up) = agent.platform.uptime()
        && up < boot_delay
    {
        next = next.max(Instant::now() + (boot_delay - up));
    }

    let mut postponed = 0;
    let mut last_reason = String::new();
    loop {
        if last_reason.is_empty() {
            tracing::info!("next speed test in {}", report::human_duration(next.saturating_duration_since(Instant::now())));
        }
        tokio::select! {
            _ = tokio::time::sleep_until(next) => {}
            _ = stopped(&mut shutdown) => return,
        }
        // held through the busy-link check too, so an iperf3 test can't look like busy traffic
        let _turn = take_turn(&agent, "throughput").await;
        match gate(&agent, &store, &mut postponed).await {
            Gate::Run { cap, busy } => {
                tracing::info!(engine = ?agent.cfg.throughput.engine, cap_mb = cap / MB, "speed test starting");
                let mut rec = agent.run_speed_test(cap).await;
                if let Some(reason) = busy {
                    tracing::info!(%reason, "speed test ran on a busy link (postponed {postponed} times); flagged");
                    mark_busy(&mut rec);
                }
                tracing::info!("{}", report::summary_line(&rec));
                save(&store, &[rec]);
                postponed = 0;
                last_reason.clear();
                next = next_slot();
            }
            Gate::Retry { reason, after } => {
                // log each new reason once; repeats every half hour would only be noise
                let retry_in = report::human_duration(after);
                if reason != last_reason {
                    tracing::info!(%reason, "speed test postponed, retrying every {retry_in}");
                    last_reason = reason;
                } else {
                    tracing::debug!(%reason, "speed test still postponed");
                }
                next = Instant::now() + after;
            }
        }
    }
}

async fn gate(agent: &Agent, store: &SharedStore, postponed: &mut u32) -> Gate {
    let c = &agent.cfg.throughput;
    let retry = |reason: &str, after| Gate::Retry { reason: reason.into(), after };
    let snap = agent.snapshot();
    if snap.ctx.gateway.is_none() {
        return retry("no network", Duration::from_secs(300));
    }
    if c.skip_on_metered && agent.platform.is_metered() {
        return retry("metered connection (hotspot, cellular or Low Data Mode)", SPEEDTEST_RETRY);
    }
    if c.skip_on_battery && agent.platform.on_battery() {
        return retry("running on battery", SPEEDTEST_RETRY);
    }
    let (used, last) = {
        let s = store.lock().unwrap();
        let used = s.throughput_bytes_since(now_ms() - DAY_MS).unwrap_or(0);
        (used, s.latest_of(&SPEED_PROBES).ok().flatten())
    };
    let remaining = (c.daily_cap_mb * MB).saturating_sub(used);
    // Ookla's CLI cannot be stopped at a byte cap, so it needs a whole test's worth of budget
    let needed = match c.engine {
        SpeedEngine::Ookla => (c.per_test_cap_mb * MB).max(MIN_TEST_BUDGET),
        SpeedEngine::Cloudflare => MIN_TEST_BUDGET,
    };
    if remaining < needed {
        return retry("daily data budget used up", SPEEDTEST_RETRY);
    }

    let reference = last
        .and_then(|r| match r.data {
            ProbeData::Throughput(t) => Some((t.download.map(|d| d.mbps), t.upload.map(|u| u.mbps))),
            ProbeData::Speedtest(t) => Some((t.download.map(|d| d.mbps), t.upload.map(|u| u.mbps))),
            _ => None,
        })
        .unwrap_or((None, None));
    let busy = link_busy(agent, snap.ctx.interface.as_deref(), reference).await;
    if busy.is_some() && *postponed < BUSY_MAX_POSTPONES {
        *postponed += 1;
        return retry(busy.as_deref().unwrap_or("link busy"), BUSY_RETRY);
    }
    // after the last postponement the test runs anyway, flagged so analysis can leave it out
    Gate::Run { cap: (c.per_test_cap_mb * MB).min(remaining), busy }
}

/// Background traffic above this many Mbps makes the link busy: `pct` of the last result,
/// but at least `BUSY_MIN_MBPS`. Without the minimum, one very slow result (0.24 Mbps gives
/// a limit of 0.024) would flag the next test because of ordinary background chatter.
fn busy_limit_mbps(last_mbps: Option<f64>, pct: f64) -> f64 {
    last_mbps.map_or(BUSY_MIN_MBPS, |v| (v * pct / 100.0).max(BUSY_MIN_MBPS))
}

/// Watches the interface for `busy_check_secs` and describes the traffic if it is above
/// `busy_limit_mbps` for the reference (download, upload) speeds. Only this machine's
/// own traffic is visible, not other devices behind the same router.
async fn link_busy(agent: &Agent, ifname: Option<&str>, reference: (Option<f64>, Option<f64>)) -> Option<String> {
    let c = &agent.cfg.throughput;
    let window = Duration::from_secs(c.busy_check_secs);
    if window.is_zero() {
        return None;
    }
    let (rx_mbps, tx_mbps) = background_mbps(agent, ifname?, window).await?;
    let limit = |r: Option<f64>| busy_limit_mbps(r, c.busy_threshold_pct);
    (rx_mbps > limit(reference.0) || tx_mbps > limit(reference.1))
        .then(|| format!("link busy ({rx_mbps:.1} Mbps in, {tx_mbps:.1} Mbps out over {} s)", window.as_secs()))
}

fn mark_busy(rec: &mut Record) {
    if !rec.has_flag(flag::LINK_BUSY) {
        rec.flags.push(flag::LINK_BUSY.into());
    }
}

/// Traffic on the interface over a few seconds, in Mbps (received, sent).
async fn background_mbps(agent: &Agent, ifname: &str, window: Duration) -> Option<(f64, f64)> {
    let (rx0, tx0) = agent.platform.interface_bytes(ifname)?;
    tokio::time::sleep(window).await;
    let (rx1, tx1) = agent.platform.interface_bytes(ifname)?;
    let rate = |a: u64, b: u64| b.saturating_sub(a) as f64 * 8.0 / window.as_secs_f64() / 1e6;
    Some((rate(rx0, rx1), rate(tx0, tx1)))
}

/// iperf3 to our own server at this agent's slot in every interval, aligned to UTC so
/// agents sharing the server take turns.
async fn iperf_loop(agent: Arc<Agent>, store: SharedStore, mut shutdown: watch::Receiver<bool>) {
    let c = &agent.cfg.iperf;
    if !c.enabled || c.server.is_empty() {
        tracing::info!("iperf3 test is off (set [iperf] server in the config to turn it on)");
        return;
    }
    let (interval, offset) = iperf_schedule(c);
    loop {
        let wait = next_aligned(now_ms() / 1000, interval, offset);
        tracing::info!(server = %c.server, port = c.port, slot = c.slot, "next iperf3 test in {}", report::human_duration(wait));
        if sleep_or_shutdown(wait, &mut shutdown).await {
            return;
        }
        if c.skip_on_metered && agent.platform.is_metered() {
            tracing::info!("iperf3 test skipped: metered connection");
            continue;
        }
        let used = store.lock().unwrap().throughput_bytes_since(now_ms() - DAY_MS).unwrap_or(0);
        if used >= agent.cfg.throughput.daily_cap_mb * MB {
            tracing::info!(used_mb = used / MB, "iperf3 test skipped: daily data budget used up");
            continue;
        }
        let mut retries = 0;
        let rec = loop {
            let rec = {
                let _turn = take_turn(&agent, "iperf").await;
                // no postponing here: moving off the slot would collide with other agents
                let busy = link_busy(&agent, agent.snapshot().ctx.interface.as_deref(), last_iperf_speeds(&store)).await;
                let mut rec = agent.run_iperf().await;
                if let Some(reason) = busy {
                    tracing::info!(%reason, "iperf3 ran on a busy link; flagged");
                    mark_busy(&mut rec);
                }
                rec
            };
            if !rec.has_flag(flag::SERVER_BUSY) || retries >= c.busy_retries {
                break rec;
            }
            retries += 1;
            tracing::info!(retries, "iperf3 server busy, retrying in {} s", c.busy_retry_secs);
            if sleep_or_shutdown(Duration::from_secs(c.busy_retry_secs), &mut shutdown).await {
                return;
            }
        };
        tracing::info!("{}", report::summary_line(&rec));
        save(&store, &[rec]);
    }
}

/// (download, upload) Mbps of the last successful iperf3 test, the busy-link reference.
fn last_iperf_speeds(store: &SharedStore) -> (Option<f64>, Option<f64>) {
    let q = RecordQuery { probe: Some("iperf"), limit: Some(10), ..Default::default() };
    let recs = store.lock().unwrap().query(&q).unwrap_or_default();
    recs.into_iter()
        .find_map(|r| match r.data {
            ProbeData::Iperf(d) if d.download.is_some() || d.upload.is_some() => {
                Some((d.download.map(|x| x.mbps), d.upload.map(|x| x.mbps)))
            }
            _ => None,
        })
        .unwrap_or((None, None))
}

/// The interval and this agent's offset into it, in seconds.
fn iperf_schedule(c: &netprobe_core::config::IperfConfig) -> (u64, u64) {
    let interval = ((c.interval_hours * 3600.0) as u64).max(600);
    (interval, (u64::from(c.slot) * c.slot_minutes * 60) % interval)
}

/// Time until the next moment after `now` (unix seconds) that is `offset` past a
/// multiple of `interval`.
fn next_aligned(now: i64, interval: u64, offset: u64) -> Duration {
    let (now, interval, offset) = (now.max(0) as u64, interval.max(1), offset % interval.max(1));
    let into = (now + interval - offset) % interval;
    Duration::from_secs(interval - into)
}

/// Writes an "agent alive" record on a fixed schedule, the first one right away.
async fn heartbeat_loop(agent: Arc<Agent>, store: SharedStore, mut shutdown: watch::Receiver<bool>) {
    let started = std::time::Instant::now();
    let period = Duration::from_secs(agent.cfg.heartbeat.interval_secs.max(10));
    let mut ticker = tokio::time::interval(period);
    // after sleep or a stall, carry on from now instead of firing a burst of catch-up beats
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = stopped(&mut shutdown) => return,
        }
        let buffered = if agent.cfg.upload.url.trim().is_empty() { None } else { store.lock().unwrap().unsent_count().ok() };
        let rec = agent.heartbeat_record(started, period, buffered).await;
        save(&store, &[rec]);
    }
}

async fn tcp_system_loop(agent: Arc<Agent>, store: SharedStore, mut shutdown: watch::Receiver<bool>) {
    let Some(mut prev) = agent.platform.system_tcp_counters() else {
        tracing::info!("system TCP counters are not readable (macOS allows only root); per-test retransmissions are still measured");
        return;
    };
    let mut prev_at = Instant::now();
    loop {
        if sleep_or_shutdown(TCP_SYSTEM_INTERVAL, &mut shutdown).await {
            return;
        }
        let Some(cur) = agent.platform.system_tcp_counters() else { continue };
        let rec = agent.tcp_system_record(prev, cur, prev_at.elapsed());
        save(&store, &[rec]);
        prev = cur;
        prev_at = Instant::now();
    }
}

async fn maintenance_loop(agent: Arc<Agent>, store: SharedStore, mut shutdown: watch::Receiver<bool>) {
    let s = &agent.cfg.storage;
    loop {
        if sleep_or_shutdown(Duration::from_secs(60), &mut shutdown).await {
            return;
        }
        let result = {
            let mut db = store.lock().unwrap();
            // while uploading is on, records not uploaded yet are kept longer
            let keep_unsent = (!agent.cfg.upload.url.trim().is_empty()).then_some(agent.cfg.upload.keep_unsent_days);
            db.rollup(now_ms())
                .and_then(|rows| Ok((rows, db.prune(now_ms(), s.raw_retention_days, s.hourly_retention_days, keep_unsent)?)))
        };
        match result {
            Ok((rows, (raw, hourly))) => tracing::debug!(rows, raw, hourly, "rollup and prune done"),
            Err(e) => tracing::error!(error = %e, "maintenance failed"),
        }
        if sleep_or_shutdown(MAINTENANCE_INTERVAL - Duration::from_secs(60), &mut shutdown).await {
            return;
        }
    }
}

/// Re-checks the clock against NTP every `check_minutes`.
async fn clock_loop(agent: Arc<Agent>, mut shutdown: watch::Receiver<bool>) {
    if !agent.cfg.clock.enabled {
        return;
    }
    let period = Duration::from_secs(agent.cfg.clock.check_minutes.max(5) * 60);
    loop {
        if sleep_or_shutdown(period, &mut shutdown).await {
            return;
        }
        agent.check_clock().await;
    }
}

/// Uploads waiting records soon after start and then every `interval_secs`. Failures are
/// logged once per distinct reason; the records stay in the local database meanwhile.
async fn upload_loop(agent: Arc<Agent>, store: SharedStore, mut shutdown: watch::Receiver<bool>) {
    let c = &agent.cfg.upload;
    if c.url.trim().is_empty() {
        tracing::info!("uploading is off (set [upload] url in the config to send records to the backend)");
        return;
    }
    tracing::info!(url = %c.url, "uploading records every {}", report::human_duration(Duration::from_secs(c.interval_secs)));
    let period = Duration::from_secs(c.interval_secs.max(30));
    let mut last_error = String::new();
    let mut wait = Duration::from_secs(20);
    loop {
        if sleep_or_shutdown(wait, &mut shutdown).await {
            return;
        }
        wait = period;
        match upload::upload_pending(&agent, &store).await {
            upload::Outcome::Done { sent, rejected, waiting } => {
                if !last_error.is_empty() {
                    tracing::info!("uploading works again");
                    last_error.clear();
                }
                if sent + rejected > 0 {
                    tracing::info!(sent, rejected, waiting, "uploaded records");
                }
            }
            upload::Outcome::Failed(e) => {
                if e != last_error {
                    tracing::warn!(error = %e, "upload failed; the records stay buffered and are retried");
                    last_error = e;
                } else {
                    tracing::debug!(error = %e, "upload still failing");
                }
            }
        }
    }
}

/// Logs when the machine moves to a different network (new Wi-Fi, sleep/resume).
async fn network_watch(agent: Arc<Agent>, mut shutdown: watch::Receiver<bool>) {
    let mut last = agent.snapshot().network_id;
    loop {
        if sleep_or_shutdown(NETWORK_WATCH_INTERVAL, &mut shutdown).await {
            return;
        }
        let snap = agent.snapshot();
        if snap.network_id != last {
            tracing::info!(
                network = snap.network_id.as_deref().unwrap_or("none"),
                interface = snap.ctx.interface.as_deref().unwrap_or("none"),
                gateway = ?snap.ctx.gateway,
                "network changed"
            );
            last = snap.network_id;
        }
    }
}

pub fn now_ms() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_line_up_on_the_clock() {
        let three_h = 3 * 3600;
        // 00:00 UTC exactly: slot 0 waits a full interval, slot 2 waits 10 minutes
        assert_eq!(next_aligned(0, three_h, 0), Duration::from_secs(three_h));
        assert_eq!(next_aligned(0, three_h, 600), Duration::from_secs(600));
        // 00:12: slot 2 (00:10) has passed, so its next turn is 03:10
        assert_eq!(next_aligned(720, three_h, 600), Duration::from_secs(three_h - 120));
        // 02:59:00 for slot 0: one minute to go
        assert_eq!(next_aligned(three_h as i64 - 60, three_h, 0), Duration::from_secs(60));
    }

    #[test]
    fn busy_limit_never_drops_below_the_minimum() {
        // a 0.24 / 1.26 Mbps result must not turn 0.2 Mbps of background chatter into a busy link
        assert_eq!(busy_limit_mbps(Some(0.24), 10.0), 1.0);
        assert_eq!(busy_limit_mbps(Some(1.26), 10.0), 1.0);
        // no earlier result, or one without a usable speed
        assert_eq!(busy_limit_mbps(None, 10.0), 1.0);
        assert_eq!(busy_limit_mbps(Some(0.0), 10.0), 1.0);
        // from 10 Mbps up the percentage decides, as before
        assert_eq!(busy_limit_mbps(Some(10.0), 10.0), 1.0);
        assert_eq!(busy_limit_mbps(Some(90.0), 10.0), 9.0);
        assert_eq!(busy_limit_mbps(Some(40.0), 25.0), 10.0);
    }

    #[test]
    fn slot_offset_wraps_inside_the_interval() {
        let c = netprobe_core::config::IperfConfig { slot: 4, slot_minutes: 5, interval_hours: 3.0, ..Default::default() };
        assert_eq!(iperf_schedule(&c), (10_800, 1_200));
    }
}
