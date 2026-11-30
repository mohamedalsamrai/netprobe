//! Linux, and OpenWrt routers in particular. Everything comes from /proc and /sys (parsed
//! in `procfs`), so it needs no extra libraries and works the same on every CPU.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Duration;

use crate::{LinkType, NetworkContext, Platform, SockRef, TcpCounters, TcpSockStats, procfs};

const IFF_POINTOPOINT: u32 = 0x10;

/// OpenWrt's /etc/resolv.conf points at its own dnsmasq; the resolvers it forwards to
/// (the ISP's, from DHCP or PPPoE) are in the first two files.
const RESOLV_FILES: &[&str] = &[
    "/tmp/resolv.conf.d/resolv.conf.auto",
    "/tmp/resolv.conf.auto",
    "/run/systemd/resolve/resolv.conf",
    "/etc/resolv.conf",
];

pub struct Linux {
    name: String,
    router: bool,
}

impl Linux {
    pub fn new() -> Self {
        let arch = std::env::consts::ARCH;
        match fs::read_to_string("/etc/openwrt_release") {
            Ok(text) => {
                let release = procfs::openwrt_release(&text).unwrap_or_else(|| "unknown".into());
                Self { name: format!("openwrt-{release}/{arch}"), router: true }
            }
            Err(_) => {
                let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
                Self { name: format!("linux-{}/{arch}", kernel.trim()), router: false }
            }
        }
    }
}

impl Platform for Linux {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn socket_tcp_stats(&self, sock: SockRef<'_>) -> Option<TcpSockStats> {
        let mut buf = [0u8; 256];
        let mut len = buf.len() as libc::socklen_t;
        let rc = unsafe { libc::getsockopt(sock.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, buf.as_mut_ptr().cast(), &mut len) };
        if rc != 0 {
            return None;
        }
        procfs::tcp_info(&buf[..(len as usize).min(buf.len())])
    }

    fn system_tcp_counters(&self) -> Option<TcpCounters> {
        let (sent_segments, retrans_segments) = procfs::tcp_segments(&fs::read_to_string("/proc/net/snmp").ok()?)?;
        // the kernel keeps these in an unsigned long
        Some(TcpCounters { sent_segments, retrans_segments, counter_bits: usize::BITS })
    }

    fn dns_servers(&self) -> Vec<IpAddr> {
        for file in RESOLV_FILES {
            let servers: Vec<IpAddr> = fs::read_to_string(file)
                .map(|t| procfs::nameservers(&t))
                .unwrap_or_default()
                .into_iter()
                .filter(|ip| !ip.is_loopback())
                .collect();
            if !servers.is_empty() {
                return servers;
            }
        }
        Vec::new()
    }

    fn network_context(&self) -> NetworkContext {
        let Some((interface, gateway)) = fs::read_to_string("/proc/net/route").ok().as_deref().and_then(procfs::default_route) else {
            return NetworkContext::default();
        };
        let gateway = gateway.or_else(|| peer_address(&interface));
        let gateway_mac = gateway.and_then(|gw| {
            procfs::arp_mac(&fs::read_to_string("/proc/net/arp").ok()?, gw, Some(&interface))
        });
        NetworkContext { link: Some(link_type(&interface)), interface: Some(interface), gateway: gateway.map(IpAddr::V4), gateway_mac }
    }

    fn interface_bytes(&self, ifname: &str) -> Option<(u64, u64)> {
        let read = |name: &str| sys_net(ifname, &format!("statistics/{name}"))?.trim().parse::<u64>().ok();
        Some((read("rx_bytes")?, read("tx_bytes")?))
    }

    fn is_metered(&self) -> bool {
        self.network_context().link == Some(LinkType::Cellular)
    }

    fn on_battery(&self) -> bool {
        let Ok(dir) = fs::read_dir("/sys/class/power_supply") else {
            return false;
        };
        let read = |p: &Path, f: &str| fs::read_to_string(p.join(f)).ok().map(|s| s.trim().to_string());
        let supplies: Vec<_> = dir
            .flatten()
            .map(|e| {
                let p = e.path();
                (read(&p, "type").unwrap_or_default(), read(&p, "online"), read(&p, "status"))
            })
            .collect();
        procfs::on_battery(&supplies)
    }

    fn uptime(&self) -> Option<Duration> {
        procfs::uptime(&fs::read_to_string("/proc/uptime").ok()?)
    }

    fn is_router(&self) -> bool {
        self.router
    }
}

/// A file under /sys/class/net/<ifname>/.
fn sys_net(ifname: &str, file: &str) -> Option<String> {
    if ifname.is_empty() || ifname.contains('/') || ifname.starts_with('.') {
        return None;
    }
    fs::read_to_string(Path::new("/sys/class/net").join(ifname).join(file)).ok()
}

fn link_type(ifname: &str) -> LinkType {
    let base = Path::new("/sys/class/net").join(ifname);
    let wireless = base.join("wireless").exists() || base.join("phy80211").exists();
    let arphrd = sys_net(ifname, "type").and_then(|t| t.trim().parse().ok());
    procfs::link_type(ifname, &sys_net(ifname, "uevent").unwrap_or_default(), arphrd, wireless)
}

/// The far end of a point-to-point link such as PPPoE, which /proc/net/route leaves out.
fn peer_address(ifname: &str) -> Option<Ipv4Addr> {
    let flags = u32::from_str_radix(sys_net(ifname, "flags")?.trim().trim_start_matches("0x"), 16).ok()?;
    // on other links SIOCGIFDSTADDR returns the interface's own address
    if flags & IFF_POINTOPOINT == 0 || ifname.len() >= libc::IFNAMSIZ {
        return None;
    }
    let sock = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // struct ifreq: the name in 16 bytes, then a struct sockaddr_in
    let mut req = [0u8; 40];
    req[..ifname.len()].copy_from_slice(ifname.as_bytes());
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFDSTADDR as _, req.as_mut_ptr()) };
    if rc != 0 || i32::from(u16::from_ne_bytes([req[16], req[17]])) != libc::AF_INET {
        return None;
    }
    let ip = Ipv4Addr::new(req[20], req[21], req[22], req[23]);
    (!ip.is_unspecified()).then_some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// libc 0.2.190 and 0.2.191 get these wrong on MIPS64, which is why Cargo.toml pins an
    /// older one. The standard library has its own copy of libc, fixed by the nightly
    /// pinned in the workflow; the TCP tests of netprobe-probes cover that one.
    #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
    #[test]
    fn libc_has_the_mips_socket_constants() {
        assert_eq!((libc::SOL_SOCKET, libc::SO_ERROR, libc::SO_REUSEADDR, libc::SOCK_STREAM), (0xffff, 0x1007, 0x4, 2));
    }

    /// Runs on the build machine in CI and inside QEMU for each router CPU.
    #[test]
    fn reads_this_machine() {
        let p = Linux::new();
        assert!(p.name().starts_with("linux-") || p.name().starts_with("openwrt-"), "{}", p.name());
        assert!(p.uptime().is_some());
        assert!(p.system_tcp_counters().is_some());
        if let Some(ifname) = p.network_context().interface {
            assert!(p.interface_bytes(&ifname).is_some(), "no counters for {ifname}");
        }
        assert!(p.interface_bytes("../../etc").is_none());
    }
}
