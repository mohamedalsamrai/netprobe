//! Windows: IP Helper for the route, resolvers, neighbour table and counters, SIO_TCP_INFO
//! for per-socket TCP statistics, the Network List Manager for metered connections and
//! GetSystemPowerStatus for the power source. Everything here works for an ordinary
//! account (the service runs as LocalService), no administrator rights needed.

use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::io::AsRawSocket;
use std::ptr;
use std::time::Duration;

use windows::Wdk::System::SystemServices::RtlGetVersion;
use windows::Win32::Foundation::{NO_ERROR, RPC_E_CHANGED_MODE};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
    GetAdaptersAddresses, GetBestRoute2, GetIfEntry2, GetIfTable2, GetIpNetTable2, GetTcpStatisticsEx,
    IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_WWANPP, IF_TYPE_WWANPP2,
    IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IF_TABLE2, MIB_IPFORWARD_ROW2, MIB_IPNET_TABLE2, MIB_TCPSTATS_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::NetworkListManager::{
    INetworkCostManager, NLM_CONNECTION_COST_FIXED, NLM_CONNECTION_COST_OVERDATALIMIT, NLM_CONNECTION_COST_ROAMING,
    NLM_CONNECTION_COST_VARIABLE, NetworkListManager,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SIO_TCP_INFO, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, SOCKET, TCP_INFO_v0,
    WSAIoctl,
};
use windows::Win32::System::Com::{CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize};
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::SystemInformation::{GetTickCount64, OSVERSIONINFOW};

use crate::{LinkType, NetworkContext, Platform, SockRef, TcpCounters, TcpSockStats};

pub struct Windows {
    os_version: String,
}

impl Windows {
    pub fn new() -> Self {
        let mut v = OSVERSIONINFOW { dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32, ..Default::default() };
        let os_version = if unsafe { RtlGetVersion(&mut v) }.is_ok() {
            format!("{}.{}.{}", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber)
        } else {
            "unknown".into()
        };
        Self { os_version }
    }
}

impl Platform for Windows {
    fn name(&self) -> String {
        format!("windows-{}/{}", self.os_version, std::env::consts::ARCH)
    }

    /// SIO_TCP_INFO (Windows 10 1703 and later). It counts bytes, not packets, so
    /// `tx_packets` stays 0 and the speed test computes the upload retransmission rate
    /// from retransmitted bytes instead.
    fn socket_tcp_stats(&self, sock: SockRef<'_>) -> Option<TcpSockStats> {
        let version: u32 = 0;
        let mut info = TCP_INFO_v0::default();
        let mut returned = 0u32;
        let rc = unsafe {
            WSAIoctl(
                SOCKET(sock.as_raw_socket() as usize),
                SIO_TCP_INFO,
                Some((&raw const version).cast()),
                size_of::<u32>() as u32,
                Some((&raw mut info).cast()),
                size_of::<TCP_INFO_v0>() as u32,
                &mut returned,
                None,
                None,
            )
        };
        if rc != 0 || (returned as usize) < size_of::<TCP_INFO_v0>() {
            return None;
        }
        Some(TcpSockStats {
            tx_packets: 0,
            tx_bytes: info.BytesOut,
            tx_retrans_packets: 0,
            tx_retrans_bytes: u64::from(info.BytesRetrans),
            rx_packets: 0,
            rx_bytes: info.BytesIn,
            rx_out_of_order_bytes: u64::from(info.BytesReordered),
            srtt_ms: f64::from(info.RttUs) / 1000.0,
        })
    }

    /// IPv4 TCP counters (RFC 1213 tcpOutSegs / tcpRetransSegs), readable by any user.
    fn system_tcp_counters(&self) -> Option<TcpCounters> {
        let mut s = MIB_TCPSTATS_LH::default();
        if unsafe { GetTcpStatisticsEx(&mut s, u32::from(AF_INET.0)) } != NO_ERROR.0 || s.dwOutSegs == 0 {
            return None;
        }
        Some(TcpCounters {
            sent_segments: u64::from(s.dwOutSegs),
            retrans_segments: u64::from(s.dwRetransSegs),
            counter_bits: 32,
        })
    }

    /// The resolvers of the adapter that carries the default route, else of every adapter
    /// that is up.
    fn dns_servers(&self) -> Vec<IpAddr> {
        let primary = best_route().map(|r| r.InterfaceIndex);
        let adapters = adapters();
        let mut out = adapter_dns(&adapters, primary);
        if out.is_empty() {
            out = adapter_dns(&adapters, None);
        }
        out
    }

    fn network_context(&self) -> NetworkContext {
        let Some(route) = best_route() else {
            return NetworkContext::default();
        };
        let index = route.InterfaceIndex;
        let gateway = unsafe { sockaddr_inet_ip(&route.NextHop) }.filter(|ip| !ip.is_unspecified());
        let mut row = MIB_IF_ROW2 { InterfaceIndex: index, ..Default::default() };
        let (interface, link) = if unsafe { GetIfEntry2(&mut row) } == NO_ERROR {
            (Some(wide_to_string(&row.Alias)), Some(link_type(row.Type)))
        } else {
            (None, None)
        };
        let gateway_mac = match gateway {
            Some(IpAddr::V4(gw)) => gateway_mac(gw, index),
            _ => None,
        };
        NetworkContext { interface, link, gateway, gateway_mac }
    }

    /// 64-bit octet counters of the interface whose friendly name (alias) is `ifname`.
    fn interface_bytes(&self, ifname: &str) -> Option<(u64, u64)> {
        let mut table: *mut MIB_IF_TABLE2 = ptr::null_mut();
        if unsafe { GetIfTable2(&mut table) } != NO_ERROR || table.is_null() {
            return None;
        }
        let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
        let found = rows.iter().find(|r| wide_to_string(&r.Alias) == ifname).map(|r| (r.InOctets, r.OutOctets));
        unsafe { FreeMibTable(table.cast()) };
        found
    }

    /// Metered as Windows sees it (Settings → Network → "Metered connection", or a
    /// cellular plan), or a cellular link.
    fn is_metered(&self) -> bool {
        if self.network_context().link == Some(LinkType::Cellular) {
            return true;
        }
        unsafe {
            let init = CoInitializeEx(None, COINIT_MULTITHREADED);
            // a thread already in another apartment can still create the object
            let must_uninit = init.is_ok();
            if init.is_err() && init != RPC_E_CHANGED_MODE {
                return false;
            }
            let mut cost = 0u32;
            let ok = CoCreateInstance::<_, INetworkCostManager>(&NetworkListManager, None, CLSCTX_ALL)
                .and_then(|m| m.GetCost(&mut cost, ptr::null()))
                .is_ok();
            if must_uninit {
                CoUninitialize();
            }
            let metered = NLM_CONNECTION_COST_FIXED.0
                | NLM_CONNECTION_COST_VARIABLE.0
                | NLM_CONNECTION_COST_OVERDATALIMIT.0
                | NLM_CONNECTION_COST_ROAMING.0;
            ok && cost & metered as u32 != 0
        }
    }

    fn on_battery(&self) -> bool {
        let mut s = SYSTEM_POWER_STATUS::default();
        // ACLineStatus: 0 offline, 1 online, 255 unknown (desktops without a battery report 1)
        unsafe { GetSystemPowerStatus(&mut s) }.is_ok() && s.ACLineStatus == 0
    }

    fn uptime(&self) -> Option<Duration> {
        Some(Duration::from_millis(unsafe { GetTickCount64() }))
    }
}

/// The resolvers of the adapters that are up, or of only the one with index `only`.
fn adapter_dns(adapters: &Adapters, only: Option<u32>) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    adapters.walk(|a| {
        let index = unsafe { a.Anonymous1.Anonymous.IfIndex };
        if only.is_some_and(|i| i != index) || a.OperStatus != IfOperStatusUp || a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            return;
        }
        let mut dns = a.FirstDnsServerAddress;
        while !dns.is_null() {
            let d = unsafe { &*dns };
            if let Some(ip) = unsafe { sockaddr_ip(d.Address.lpSockaddr) }
                && !is_placeholder_dns(ip)
                && !out.contains(&ip)
            {
                out.push(ip);
            }
            dns = d.Next;
        }
    });
    out
}

/// The route the stack would use to reach the internet.
fn best_route() -> Option<MIB_IPFORWARD_ROW2> {
    let mut dest = SOCKADDR_INET::default();
    dest.Ipv4 = SOCKADDR_IN { sin_family: AF_INET, ..Default::default() };
    dest.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([1, 1, 1, 1]);
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let rc = unsafe { GetBestRoute2(None, 0, None, &dest, 0, &mut route, &mut source) };
    (rc == NO_ERROR).then_some(route)
}

/// Looks the gateway up in the neighbour (ARP) table.
fn gateway_mac(gw: Ipv4Addr, index: u32) -> Option<[u8; 6]> {
    let mut table: *mut MIB_IPNET_TABLE2 = ptr::null_mut();
    if unsafe { GetIpNetTable2(AF_INET, &mut table) } != NO_ERROR || table.is_null() {
        return None;
    }
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
    // NL_NEIGHBOR_STATE: 0 unreachable, 1 incomplete, 2 probe and up have a valid address
    let mac = rows
        .iter()
        .filter(|r| r.InterfaceIndex == index && r.PhysicalAddressLength == 6 && r.State.0 >= 2)
        .find(|r| unsafe { sockaddr_inet_ip(&r.Address) } == Some(IpAddr::V4(gw)))
        .and_then(|r| r.PhysicalAddress[..6].try_into().ok());
    unsafe { FreeMibTable(table.cast()) };
    mac.filter(|m: &[u8; 6]| m.iter().any(|&b| b != 0))
}

fn link_type(if_type: u32) -> LinkType {
    match if_type {
        IF_TYPE_IEEE80211 => LinkType::Wifi,
        IF_TYPE_ETHERNET_CSMACD => LinkType::Ethernet,
        IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => LinkType::Cellular,
        _ => LinkType::Other,
    }
}

/// Windows lists fec0:0:0:ffff::1–3 on adapters that have no IPv6 resolver configured.
fn is_placeholder_dns(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfec0)
}

/// The GetAdaptersAddresses list, kept in its own buffer.
struct Adapters(Vec<u64>);

impl Adapters {
    fn walk(&self, mut f: impl FnMut(&IP_ADAPTER_ADDRESSES_LH)) {
        if self.0.is_empty() {
            return;
        }
        let mut p = self.0.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() {
            let a = unsafe { &*p };
            f(a);
            p = a.Next;
        }
    }
}

fn adapters() -> Adapters {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size: u32 = 16 * 1024;
    // the list can grow between calls; ERROR_BUFFER_OVERFLOW (111) returns the size needed
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let rc = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC.0), flags, None, Some(buf.as_mut_ptr().cast()), &mut size)
        };
        match rc {
            0 => return Adapters(buf),
            111 => continue,
            _ => break,
        }
    }
    Adapters(Vec::new())
}

unsafe fn sockaddr_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    unsafe {
        match (*sa).sa_family {
            AF_INET => {
                let v4 = &*(sa as *const SOCKADDR_IN);
                Some(IpAddr::V4(Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes())))
            }
            AF_INET6 => {
                let v6 = &*(sa as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

unsafe fn sockaddr_inet_ip(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe { sockaddr_ip((sa as *const SOCKADDR_INET).cast()) }
}

fn wide_to_string(w: &[u16]) -> String {
    let len = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_live_system_state() {
        let p = Windows::new();
        assert!(p.name().starts_with("windows-10."), "{}", p.name());
        assert!(p.uptime().unwrap() > Duration::from_secs(1));
        let c = p.system_tcp_counters().expect("TCP counters are readable without admin");
        assert!(c.sent_segments > 0);
        let ctx = p.network_context();
        assert!(ctx.interface.is_some() && ctx.gateway.is_some(), "{ctx:?}");
        let (rx, tx) = p.interface_bytes(ctx.interface.as_deref().unwrap()).unwrap();
        assert!(rx > 0 && tx > 0);
        assert!(!p.dns_servers().is_empty());
        println!("{ctx:?} dns={:?} metered={} battery={}", p.dns_servers(), p.is_metered(), p.on_battery());
    }

    #[test]
    fn socket_stats_on_live_connection() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1 << 16];
            let mut total = 0;
            while total < 1 << 20 {
                total += s.read(&mut buf).unwrap();
            }
        });
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        c.write_all(&vec![7u8; 1 << 20]).unwrap();
        t.join().unwrap();
        let stats = Windows::new().socket_tcp_stats(std::os::windows::io::AsSocket::as_socket(&c)).unwrap();
        assert!(stats.tx_bytes >= 1 << 20, "{stats:?}");
    }

    #[test]
    fn placeholder_resolvers_are_skipped() {
        assert!(is_placeholder_dns("fec0:0:0:ffff::1".parse().unwrap()));
        assert!(!is_placeholder_dns("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_placeholder_dns("192.168.1.1".parse().unwrap()));
    }
}
