//! Where things live: macOS (and other Unix builds) and Windows.

use std::path::{Path, PathBuf};

pub const DB_FILE: &str = "netprobe.db";
pub const CONFIG_FILE: &str = "config.toml";
/// The backend token for uploads, readable only by the service account.
pub const TOKEN_FILE: &str = "upload-token";

#[cfg(unix)]
mod os {
    use std::path::PathBuf;

    pub const LABEL: &str = "com.netprobe.agent";
    pub const PLIST_PATH: &str = "/Library/LaunchDaemons/com.netprobe.agent.plist";
    pub const SERVICE_USER: &str = "_netprobe";

    pub fn system_dir() -> PathBuf {
        PathBuf::from("/Library/Application Support/netprobe")
    }

    pub fn log_dir() -> PathBuf {
        PathBuf::from("/Library/Logs/netprobe")
    }

    pub fn bin_path() -> PathBuf {
        PathBuf::from("/usr/local/bin/netprobe")
    }

    /// Per-user data directory, used by `netprobe run` when started by hand.
    pub fn user_dir() -> PathBuf {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        home.join("Library/Application Support/netprobe")
    }

    /// How to run a command that needs administrator rights.
    pub fn admin_cmd(sub: &str) -> String {
        format!("`sudo netprobe {sub}`")
    }

    /// How to restart the service after editing the config.
    pub fn restart_hint() -> String {
        format!("sudo launchctl kickstart -k system/{LABEL}")
    }
}

#[cfg(windows)]
mod os {
    use std::path::PathBuf;

    pub const SERVICE_NAME: &str = "netprobe";

    fn env_dir(var: &str, fallback: &str) -> PathBuf {
        std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(fallback))
    }

    /// C:\ProgramData\netprobe
    pub fn system_dir() -> PathBuf {
        env_dir("ProgramData", r"C:\ProgramData").join("netprobe")
    }

    pub fn log_dir() -> PathBuf {
        system_dir().join("logs")
    }

    /// C:\Program Files\netprobe\netprobe.exe
    pub fn bin_path() -> PathBuf {
        env_dir("ProgramFiles", r"C:\Program Files").join(r"netprobe\netprobe.exe")
    }

    /// %LOCALAPPDATA%\netprobe, used by `netprobe run` when started by hand.
    pub fn user_dir() -> PathBuf {
        env_dir("LOCALAPPDATA", ".").join("netprobe")
    }

    pub fn admin_cmd(sub: &str) -> String {
        format!("`netprobe {sub}` in a terminal opened as administrator")
    }

    pub fn restart_hint() -> String {
        format!("Restart-Service {SERVICE_NAME} (PowerShell as administrator)")
    }
}

pub use os::*;

/// The directory to read results from: the explicit one, else the service's if it has
/// a database, else the user's.
pub fn read_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    let system = system_dir();
    if system.join(DB_FILE).exists() { system } else { user_dir() }
}

/// The config file to use when none is given: the service's, else the user's.
pub fn default_config() -> PathBuf {
    let system = system_dir().join(CONFIG_FILE);
    if system.exists() { system } else { user_dir().join(CONFIG_FILE) }
}
