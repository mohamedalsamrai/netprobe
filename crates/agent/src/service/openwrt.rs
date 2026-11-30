//! OpenWrt: a procd init script starts the agent at boot and restarts it if it stops. Its
//! files are in /etc/netprobe; its log goes to the system log (`logread -e netprobe`).

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, bail};

use crate::paths::{BIN_PATH, CONFIG_FILE, INIT_SCRIPT, KEEP_FILE, SYSTEM_DIR, TOKEN_FILE};

const INIT: &str = include_str!("../../../../packaging/openwrt/netprobe.init");

/// How to apply a config change.
pub const RESTART_HINT: &str = "/etc/init.d/netprobe restart";
/// Commands that need root are typed as they are: an OpenWrt shell is root already.
pub const SUDO: &str = "";

pub fn install() -> anyhow::Result<()> {
    ensure_root()?;
    if !Path::new("/etc/rc.common").exists() || !Path::new("/sbin/procd").exists() {
        bail!(
            "`netprobe install` sets up an OpenWrt (procd) service; elsewhere start \
             `netprobe run --config <file> --data-dir <dir>` from the system's own service manager"
        );
    }

    let exe = std::env::current_exe()?.canonicalize()?;
    if exe != Path::new(BIN_PATH) {
        // copy then rename, so a running copy is replaced atomically
        let tmp = format!("{BIN_PATH}.new");
        if let Err(e) = std::fs::copy(&exe, &tmp) {
            let _ = std::fs::remove_file(&tmp);
            bail!("cannot copy {} to {tmp}: {e} (is the flash full? `df -h /overlay`)", exe.display());
        }
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        std::fs::rename(&tmp, BIN_PATH)?;
        println!("installed {BIN_PATH}");
    }

    std::fs::create_dir_all(SYSTEM_DIR)?;
    std::fs::set_permissions(SYSTEM_DIR, std::fs::Permissions::from_mode(0o755))?;
    let config = Path::new(SYSTEM_DIR).join(CONFIG_FILE);
    if !config.exists() {
        std::fs::write(&config, super::router_config())?;
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644))?;
        println!("wrote default config {}", config.display());
    }

    write_file(INIT_SCRIPT, INIT, 0o755)?;
    // keep the agent's identity, token and settings across firmware upgrades
    let keep: String = ["config.toml", "identity.json", TOKEN_FILE].iter().map(|f| format!("{SYSTEM_DIR}/{f}\n")).collect();
    if let Some(dir) = Path::new(KEEP_FILE).parent() {
        std::fs::create_dir_all(dir)?;
    }
    write_file(KEEP_FILE, &keep, 0o644)?;

    run(INIT_SCRIPT, &["enable"])?;
    run(INIT_SCRIPT, &["restart"])?;

    println!("netprobe is installed and starts with every boot.");
    println!("  status:  netprobe status");
    println!("  logs:    logread -e netprobe");
    println!("  config:  {} (then: {RESTART_HINT})", config.display());
    Ok(())
}

pub fn uninstall(purge: bool) -> anyhow::Result<()> {
    ensure_root()?;
    if Path::new(INIT_SCRIPT).exists() {
        let _ = run(INIT_SCRIPT, &["stop"]);
        let _ = run(INIT_SCRIPT, &["disable"]);
        println!("stopped the service");
    }
    for path in [INIT_SCRIPT, KEEP_FILE, BIN_PATH] {
        if Path::new(path).exists() {
            std::fs::remove_file(path)?;
            println!("removed {path}");
        }
    }
    if purge {
        if Path::new(SYSTEM_DIR).exists() {
            std::fs::remove_dir_all(SYSTEM_DIR)?;
            println!("removed {SYSTEM_DIR}");
        }
    } else {
        println!("kept measurements in {SYSTEM_DIR} (use --purge to delete them)");
    }
    Ok(())
}

/// "running (pid 123)", "installed, not running" or "not installed".
pub fn state() -> String {
    if !Path::new(INIT_SCRIPT).exists() {
        return "not installed".into();
    }
    match service_pid() {
        Some(pid) => format!("running (pid {pid})"),
        None => "installed, not running".into(),
    }
}

/// The process running `netprobe run`, found in /proc.
fn service_pid() -> Option<u32> {
    let me = std::process::id();
    std::fs::read_dir("/proc").ok()?.flatten().find_map(|e| {
        let pid: u32 = e.file_name().to_str()?.parse().ok()?;
        let cmdline = std::fs::read(e.path().join("cmdline")).ok()?;
        let mut args = cmdline.split(|b| *b == 0);
        let exe = args.next()?;
        (pid != me && exe.ends_with(b"netprobe") && args.next() == Some(b"run".as_slice())).then_some(pid)
    })
}

pub(crate) fn ensure_root() -> anyhow::Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("this needs root");
    }
    Ok(())
}

/// The service runs as root, which owns the token file already.
pub(crate) fn token_owner() -> Option<(u32, u32)> {
    None
}

fn write_file(path: &str, content: &str, mode: u32) -> anyhow::Result<()> {
    std::fs::write(path, content).with_context(|| format!("write {path}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn run(cmd: &str, args: &[&str]) -> anyhow::Result<()> {
    let out = Command::new(cmd).args(args).output().with_context(|| format!("run {cmd}"))?;
    if !out.status.success() {
        bail!("{cmd} {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}
