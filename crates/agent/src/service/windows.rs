//! `netprobe install` / `uninstall` on Windows: a service that starts at boot and runs as
//! the built-in LocalService account, the least privileged account a service can have.
//! The service also gets its own SID (`NT SERVICE\netprobe`), so files can be given to
//! this service alone, the way `_netprobe` owns them on macOS.

use std::ffi::OsString;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, bail};
use netprobe_core::Config;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetTokenInformation, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SetFileSecurityW, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{HSTRING, PCWSTR};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceSidType, ServiceStartType,
    ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::paths::{CONFIG_FILE, SERVICE_NAME, bin_path, log_dir, restart_hint, system_dir};

const DISPLAY_NAME: &str = "netprobe network quality agent";
const DESCRIPTION: &str = "Measures network quality in the background and keeps the results locally.";
const ACCOUNT: &str = r"NT AUTHORITY\LocalService";
const SERVICE_SID: &str = r"NT SERVICE\netprobe";
/// Folder for iperf3.exe and speedtest.exe, searched by the agent.
const TOOLS_DIR: &str = "bin";

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DETACHED_PROCESS: u32 = 0x0000_0008;

pub fn install() -> anyhow::Result<()> {
    ensure_root()?;
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .context("open the Service Control Manager")?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
    let existing = manager.open_service(SERVICE_NAME, access).ok();
    if let Some(s) = &existing {
        stop_and_wait(s)?;
    }

    let exe = std::env::current_exe()?;
    let bin = bin_path();
    if !same_file(&exe, &bin) {
        std::fs::create_dir_all(bin.parent().context("binary path has no folder")?)?;
        let tmp = bin.with_extension("new");
        std::fs::copy(&exe, &tmp).with_context(|| format!("copy {} to {}", exe.display(), tmp.display()))?;
        // the old binary can stay locked for a moment after the service stops
        retry(|| std::fs::rename(&tmp, &bin)).with_context(|| format!("replace {}", bin.display()))?;
        println!("installed {}", bin.display());
    }

    let data = system_dir();
    for dir in [data.clone(), log_dir(), data.join(TOOLS_DIR)] {
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let config = data.join(CONFIG_FILE);
    if !config.exists() {
        std::fs::write(&config, Config::default_toml())?;
        println!("wrote default config {}", config.display());
    }

    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: bin.clone(),
        launch_arguments: vec!["run".into(), "--service".into(), "--data-dir".into(), data.clone().into_os_string()],
        dependencies: vec![],
        account_name: Some(ACCOUNT.into()),
        account_password: None,
    };
    let service = match existing {
        Some(s) => {
            s.change_config(&info).context("update the service")?;
            s
        }
        None => manager.create_service(&info, access).context("create the service")?,
    };
    service.set_description(DESCRIPTION)?;
    service.set_config_service_sid_info(ServiceSidType::Unrestricted)?;
    // like launchd's KeepAlive: restart 10 s after it stops unexpectedly
    let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(10) };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart.clone(), restart]),
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;

    // Data folder: the service may write, everyone may read (for `netprobe status`).
    // Config and tools: the service may only read them, like the root-owned config on macOS.
    let svc = format!("{SERVICE_SID}:(OI)(CI)M");
    icacls(&data, &["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX", &svc])?;
    let svc_read = format!("{SERVICE_SID}:(OI)(CI)RX");
    icacls(&data.join(TOOLS_DIR), &["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX", &svc_read])?;
    let svc_read = format!("{SERVICE_SID}:R");
    icacls(&config, &["/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F", "*S-1-5-32-545:R", &svc_read])?;

    service.start::<&str>(&[]).context("start the service")?;

    println!("netprobe is installed and starts with every boot.");
    println!("  status:  netprobe status");
    println!("  logs:    Get-Content -Wait \"{}\"", log_dir().join("netprobe.log").display());
    println!("  config:  {} (then: {})", config.display(), restart_hint());
    println!("  tools:   put iperf3.exe and speedtest.exe in {}", data.join(TOOLS_DIR).display());
    Ok(())
}

pub fn uninstall(purge: bool) -> anyhow::Result<()> {
    ensure_root()?;
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
    if let Ok(service) = manager.open_service(SERVICE_NAME, access) {
        stop_and_wait(&service)?;
        service.delete().context("delete the service")?;
        println!("removed the service");
    }

    let bin = bin_path();
    if let Some(dir) = bin.parent().filter(|d| d.exists()) {
        if same_file(&std::env::current_exe()?, &bin) {
            // a running program cannot delete itself: let cmd remove the folder once we exit
            // raw_arg: cmd does not understand the \" escaping that `arg` would add
            let script = format!("/C ping -n 3 127.0.0.1 >NUL & rmdir /S /Q \"{}\"", dir.display());
            Command::new("cmd").raw_arg(script).creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS).spawn()?;
            println!("removing {} after this command exits", dir.display());
        } else {
            retry(|| std::fs::remove_dir_all(dir)).with_context(|| format!("remove {}", dir.display()))?;
            println!("removed {}", dir.display());
        }
    }
    let logs = log_dir();
    if logs.exists() {
        retry(|| std::fs::remove_dir_all(&logs))?;
        println!("removed {}", logs.display());
    }
    let data = system_dir();
    if purge {
        if data.exists() {
            retry(|| std::fs::remove_dir_all(&data)).with_context(|| format!("remove {}", data.display()))?;
            println!("removed {}", data.display());
        }
    } else {
        println!("kept measurements in {} (use --purge to delete them)", data.display());
    }
    Ok(())
}

/// "running (pid 123)", "installed, stopped" or "not installed".
pub fn state() -> String {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return "unknown".into();
    };
    let Ok(service) = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) else {
        return "not installed".into();
    };
    match service.query_status() {
        Ok(s) if s.current_state == ServiceState::Running => match s.process_id {
            Some(pid) => format!("running (pid {pid})"),
            None => "running".into(),
        },
        Ok(s) => format!("installed, {}", format!("{:?}", s.current_state).to_lowercase()),
        Err(_) => "installed".into(),
    }
}

/// Fails unless this process runs elevated (a terminal opened as administrator).
pub(crate) fn ensure_root() -> anyhow::Result<()> {
    let elevated = unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            false
        } else {
            let mut e = TOKEN_ELEVATION::default();
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some((&raw mut e).cast()),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && e.TokenIsElevated != 0
        }
    };
    if !elevated {
        bail!("this needs administrator rights: open the terminal with \"Run as administrator\" and try again");
    }
    Ok(())
}

/// Writes the upload token to `path` (a temporary name), readable only by the service
/// (and administrators, as root can read it on macOS).
pub(crate) fn write_token(path: &Path, token: &str) -> anyhow::Result<()> {
    std::fs::write(path, format!("{token}\n"))?;
    let svc = format!("{SERVICE_SID}:R");
    icacls(path, &["/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F", &svc])
}

/// Creates a new file that only its owner, SYSTEM and administrators can open (the
/// identity and its salt). Ordinary users cannot read it, as with mode 0600 on macOS.
pub(crate) fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    // OW = the file's owner, the account that created it
    set_dacl(path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)")?;
    Ok(file)
}

fn set_dacl(path: &Path, sddl: &str) -> std::io::Result<()> {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None)
            .map_err(std::io::Error::other)?;
        let path = HSTRING::from(path.as_os_str());
        let result = SetFileSecurityW(
            PCWSTR(path.as_ptr()),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd,
        );
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        if result.as_bool() { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }
}

// ---- running under the Service Control Manager ----

static RUN_ARGS: OnceLock<(Option<PathBuf>, Option<PathBuf>)> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Hands the process to the Service Control Manager, which calls `service_main`.
pub fn run_service(config: Option<PathBuf>, data_dir: Option<PathBuf>) -> anyhow::Result<()> {
    let _ = RUN_ARGS.set((config, data_dir));
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("`run --service` only works when Windows starts it as a service; use `netprobe run` instead")
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_under_scm() {
        tracing::error!(error = %format!("{e:#}"), "service stopped with an error");
    }
}

fn run_under_scm() -> anyhow::Result<()> {
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            let _ = stop_tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let handle = service_control_handler::register(SERVICE_NAME, handler)?;
    let status = |state, exit: u32, wait: Duration| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: wait,
        process_id: None,
    };
    handle.set_service_status(status(ServiceState::Running, 0, Duration::ZERO))?;

    let (config, data_dir) = RUN_ARGS.get().cloned().unwrap_or_default();
    let stop = async move {
        let _ = stop_rx.wait_for(|stop| *stop).await;
        // the agent takes up to 8 s to finish the test in progress
        let _ = handle.set_service_status(status(ServiceState::StopPending, 0, Duration::from_secs(12)));
    };
    let result = crate::run_agent(config, data_dir, stop);
    // a non-zero exit code makes the failure actions restart the service
    let code = if result.is_ok() { 0 } else { 1 };
    handle.set_service_status(status(ServiceState::Stopped, code, Duration::ZERO))?;
    result
}

// ---- helpers ----

fn stop_and_wait(service: &windows_service::service::Service) -> anyhow::Result<()> {
    if service.query_status()?.current_state == ServiceState::Stopped {
        return Ok(());
    }
    let _ = service.stop();
    for _ in 0..60 {
        std::thread::sleep(Duration::from_millis(500));
        if service.query_status()?.current_state == ServiceState::Stopped {
            println!("stopped the service");
            return Ok(());
        }
    }
    bail!("the service did not stop within 30 s")
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn retry<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut last = None;
    for _ in 0..20 {
        match f() {
            Ok(v) => return Ok(v),
            Err(e) => last = Some(e),
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(last.unwrap())
}

fn icacls(path: &Path, args: &[&str]) -> anyhow::Result<()> {
    let out = Command::new("icacls")
        .arg(path)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("run icacls")?;
    if !out.status.success() {
        bail!("icacls {} failed: {}", path.display(), String::from_utf8_lossy(&out.stdout).trim());
    }
    Ok(())
}
