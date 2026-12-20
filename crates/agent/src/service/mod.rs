//! Installing netprobe as a system service: a LaunchDaemon on macOS, a Windows service on
//! Windows. Each OS lives in its own file with the same functions.

#[cfg(unix)]
mod macos;
#[cfg(unix)]
pub use macos::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use self::windows::*;
