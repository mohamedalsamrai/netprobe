//! `netprobe install` / `uninstall`: the agent as a service that starts at boot. macOS
//! uses a LaunchDaemon run by a hidden account (section 7); OpenWrt routers use a procd
//! init script run as root, as OpenWrt's own daemons are.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(target_os = "linux")]
mod openwrt;
#[cfg(target_os = "linux")]
pub use openwrt::*;

use netprobe_core::Config;

/// The config `netprobe install` writes on a router: the defaults, with two days of raw
/// records so the database fits in a router's flash. Records still waiting for upload are
/// kept longer anyway (`keep_unsent_days`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn router_config() -> String {
    Config::default_toml()
        .replace(
            "raw_retention_days = 7\n",
            "raw_retention_days = 2  # a router has little flash; records waiting for upload are kept longer\n",
        )
        .replace(
            "binary = \"speedtest\"    # Ookla's Speedtest CLI: brew install teamookla/speedtest/speedtest",
            "binary = \"speedtest\"    # Ookla's static Linux build in /usr/bin; there is none for MIPS, use [iperf] there",
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_router_config_keeps_less_history() {
        let text = router_config();
        assert_ne!(text, Config::default_toml());
        assert!(!text.contains("brew install"), "the Ookla hint was not replaced");
        let cfg = Config::parse(&text).unwrap();
        assert_eq!(cfg.storage.raw_retention_days, 2);
        assert_eq!(cfg.latency, Config::default().latency, "a router pings the same targets, without \"gateway\"");
    }
}
