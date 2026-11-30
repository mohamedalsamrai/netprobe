//! Parsers for the Linux /proc and /sys files the Linux layer reads. They do no I/O, so
//! the tests run on every OS, and in CI on big-endian MIPS under QEMU as well.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::{LinkType, TcpSockStats};

const RTF_UP: u32 = 0x1;
const RTF_GATEWAY: u32 = 0x2;
/// Set on complete entries in /proc/net/arp.
const ATF_COM: u32 = 0x2;
const ARPHRD_ETHER: u32 = 1;
const ARPHRD_RAWIP: u32 = 519;

/// The default IPv4 route in /proc/net/route, as (interface, gateway). The route with the
/// lowest metric wins, as in the kernel. A point-to-point link such as PPPoE has no gateway
/// in this file.
pub fn default_route(text: &str) -> Option<(String, Option<Ipv4Addr>)> {
    let mut best: Option<(u32, String, Option<Ipv4Addr>)> = None;
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let (Some(dest), Some(gw), Ok(flags), Ok(metric), Some(mask)) =
            (route_ipv4(f[1]), route_ipv4(f[2]), u32::from_str_radix(f[3], 16), f[6].parse::<u32>(), route_ipv4(f[7]))
        else {
            continue;
        };
        if !dest.is_unspecified() || !mask.is_unspecified() || flags & RTF_UP == 0 {
            continue;
        }
        let gateway = (flags & RTF_GATEWAY != 0 && !gw.is_unspecified()).then_some(gw);
        if best.as_ref().is_none_or(|b| metric < b.0) {
            best = Some((metric, f[0].to_string(), gateway));
        }
    }
    best.map(|(_, iface, gw)| (iface, gw))
}

/// An address in /proc/net/route. The kernel prints the address's 32 bits as a number in
/// the CPU's byte order ("0101A8C0" for 192.168.1.1 on little-endian CPUs, "C0A80101" on
/// big-endian MIPS), so the number is turned back into bytes the same way.
fn route_ipv4(hex: &str) -> Option<Ipv4Addr> {
    let v = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(v.to_ne_bytes()))
}

/// The MAC address of `ip` in /proc/net/arp, if its entry is complete. With `device`, only
/// an entry on that interface counts.
pub fn arp_mac(text: &str, ip: Ipv4Addr, device: Option<&str>) -> Option<[u8; 6]> {
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[0].parse::<Ipv4Addr>().ok() != Some(ip) || device.is_some_and(|d| d != f[5]) {
            continue;
        }
        let flags = u32::from_str_radix(f[2].trim_start_matches("0x"), 16).ok()?;
        let mac = parse_mac(f[3])?;
        if flags & ATF_COM != 0 && mac != [0; 6] {
            return Some(mac);
        }
    }
    None
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut mac {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// The `nameserver` lines of a resolv.conf, in order and without duplicates. Link-local
/// IPv6 resolvers carry a zone (fe80::1%eth0), which is dropped.
pub fn nameservers(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let addr = words.next().unwrap_or_default().split('%').next().unwrap_or_default();
        if let Ok(ip) = addr.parse::<IpAddr>()
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

/// OutSegs and RetransSegs from the two "Tcp:" lines of /proc/net/snmp. OutSegs leaves
/// out retransmitted segments, as the `TcpCounters` contract expects.
pub fn tcp_segments(text: &str) -> Option<(u64, u64)> {
    let mut lines = text.lines().filter(|l| l.starts_with("Tcp:"));
    let names: Vec<&str> = lines.next()?.split_whitespace().collect();
    let values: Vec<&str> = lines.next()?.split_whitespace().collect();
    let get = |key: &str| names.iter().position(|n| *n == key).and_then(|i| values.get(i)?.parse::<u64>().ok());
    Some((get("OutSegs")?, get("RetransSegs")?))
}

/// DISTRIB_RELEASE from /etc/openwrt_release, e.g. "24.10.8".
pub fn openwrt_release(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix("DISTRIB_RELEASE="))
        .map(|v| v.trim().trim_matches(|c| c == '\'' || c == '"').to_string())
        .filter(|v| !v.is_empty())
}

/// The first number in /proc/uptime: seconds since boot.
pub fn uptime(text: &str) -> Option<Duration> {
    let secs: f64 = text.split_whitespace().next()?.parse().ok()?;
    (secs.is_finite() && secs >= 0.0).then(|| Duration::from_secs_f64(secs))
}

/// The kind of link behind an interface, from what /sys/class/net/<name> says about it:
/// DEVTYPE in its `uevent`, its ARPHRD `type`, and whether it has a `wireless` or
/// `phy80211` entry.
pub fn link_type(name: &str, uevent: &str, arphrd: Option<u32>, wireless: bool) -> LinkType {
    let devtype = uevent.lines().find_map(|l| l.strip_prefix("DEVTYPE=")).unwrap_or_default();
    if wireless || devtype == "wlan" {
        return LinkType::Wifi;
    }
    // LTE modems: QMI/MBIM (wwan0), Qualcomm rmnet, and USB tethering (usb0)
    if devtype == "wwan" || arphrd == Some(ARPHRD_RAWIP) || ["wwan", "rmnet", "usb", "qmi"].iter().any(|p| name.starts_with(p)) {
        return LinkType::Cellular;
    }
    // OpenWrt names a PPPoE session pppoe-<interface>; it runs over Ethernet
    if name.starts_with("pppoe-") || arphrd == Some(ARPHRD_ETHER) {
        return LinkType::Ethernet;
    }
    LinkType::Other
}

/// Whether the machine runs on battery: a battery is discharging and no mains or USB supply
/// is online. Each entry is one /sys/class/power_supply/* device: (type, online, status).
pub fn on_battery(supplies: &[(String, Option<String>, Option<String>)]) -> bool {
    let external = supplies.iter().any(|(kind, online, _)| matches!(kind.as_str(), "Mains" | "USB") && online.as_deref() == Some("1"));
    let discharging = supplies.iter().any(|(kind, _, status)| kind == "Battery" && status.as_deref() == Some("Discharging"));
    discharging && !external
}

/// The fields of the kernel's `struct tcp_info` (include/uapi/linux/tcp.h) this agent uses,
/// read at their fixed offsets in the CPU's byte order. `buf` holds what
/// getsockopt(TCP_INFO) returned; fields that an older kernel does not fill are left out.
/// Linux counts out-of-order packets, not bytes, so that number stays unknown.
pub fn tcp_info(buf: &[u8]) -> Option<TcpSockStats> {
    let u32_at = |o: usize| buf.get(o..o + 4).map(|b| u64::from(u32::from_ne_bytes([b[0], b[1], b[2], b[3]])));
    let u64_at = |o: usize| buf.get(o..o + 8).map(|b| u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]));
    Some(TcpSockStats {
        srtt_ms: u32_at(68)? as f64 / 1000.0,  // tcpi_rtt, µs
        tx_retrans_packets: u32_at(100)?,     // tcpi_total_retrans
        rx_bytes: u64_at(128)?,               // tcpi_bytes_received (Linux 4.1)
        tx_packets: u32_at(136)?,             // tcpi_segs_out, retransmissions included
        rx_packets: u32_at(140)?,             // tcpi_segs_in
        // tcpi_bytes_sent (Linux 4.19), else tcpi_bytes_acked
        tx_bytes: u64_at(200).or_else(|| u64_at(120)).unwrap_or(0),
        tx_retrans_bytes: u64_at(208).unwrap_or(0), // tcpi_bytes_retrans (Linux 4.19)
        rx_out_of_order_bytes: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An address as the kernel prints it in /proc/net/route on the CPU running the test.
    fn hex(ip: [u8; 4]) -> String {
        format!("{:08X}", u32::from_ne_bytes(ip))
    }

    #[test]
    fn route_addresses_follow_the_cpu_byte_order() {
        #[cfg(target_endian = "little")]
        assert_eq!(route_ipv4("0101A8C0"), Some(Ipv4Addr::new(192, 168, 1, 1)));
        #[cfg(target_endian = "big")]
        assert_eq!(route_ipv4("C0A80101"), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(route_ipv4("zz"), None);
    }

    #[test]
    fn finds_the_default_route_with_the_lowest_metric() {
        let route = format!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
             br-lan\t{lan}\t00000000\t0001\t0\t0\t0\t{mask24}\t0\t0\t0\n\
             wwan0\t00000000\t{gw2}\t0003\t0\t0\t20\t00000000\t0\t0\t0\n\
             eth0.2\t00000000\t{gw1}\t0003\t0\t0\t10\t00000000\t0\t0\t0\n\
             eth1\t00000000\t{gw3}\t0002\t0\t0\t0\t00000000\t0\t0\t0\n",
            lan = hex([192, 168, 1, 0]),
            mask24 = hex([255, 255, 255, 0]),
            gw1 = hex([100, 64, 0, 1]),
            gw2 = hex([10, 0, 0, 1]),
            gw3 = hex([10, 9, 9, 9]),
        );
        // eth1's route is not up, and wwan0's metric is higher
        assert_eq!(default_route(&route), Some(("eth0.2".into(), Some(Ipv4Addr::new(100, 64, 0, 1)))));
        assert_eq!(default_route("Iface\tDestination\n"), None);
    }

    #[test]
    fn a_pppoe_default_route_has_no_gateway() {
        let route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\npppoe-wan\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t1492\t0\t0\n";
        assert_eq!(default_route(route), Some(("pppoe-wan".into(), None)));
    }

    #[test]
    fn reads_complete_arp_entries_only() {
        let arp = "IP address       HW type     Flags       HW address            Mask     Device\n\
                   10.0.2.2         0x1         0x2         52:55:0a:00:02:02     *        eth1\n\
                   192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        br-lan\n";
        let gw = Ipv4Addr::new(10, 0, 2, 2);
        assert_eq!(arp_mac(arp, gw, None), Some([0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]));
        assert_eq!(arp_mac(arp, gw, Some("eth1")), Some([0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]));
        assert_eq!(arp_mac(arp, gw, Some("br-lan")), None);
        assert_eq!(arp_mac(arp, Ipv4Addr::new(192, 168, 1, 50), None), None);
        assert_eq!(parse_mac("52:55:0a:00:02"), None);
    }

    #[test]
    fn reads_nameservers() {
        let text = "# Interface wan\nnameserver 10.0.2.3\nnameserver fe80::1%eth1\nsearch lan\nnameserver 10.0.2.3\nnameserver bogus\n";
        assert_eq!(nameservers(text), vec![IpAddr::from([10, 0, 2, 3]), "fe80::1".parse().unwrap()]);
    }

    #[test]
    fn reads_tcp_segment_counters() {
        let snmp = "Ip: Forwarding DefaultTTL\nIp: 1 64\n\
                    Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\n\
                    Tcp: 1 200 120000 -1 4171 12 1 76 6 2264781 1880530 931 0 2141 0\n";
        assert_eq!(tcp_segments(snmp), Some((1_880_530, 931)));
        assert_eq!(tcp_segments("Ip: 1\n"), None);
    }

    #[test]
    fn reads_the_openwrt_release_and_uptime() {
        let rel = "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.8'\nDISTRIB_ARCH='mips_24kc'\n";
        assert_eq!(openwrt_release(rel).as_deref(), Some("24.10.8"));
        assert_eq!(openwrt_release("DISTRIB_RELEASE=''\n"), None);
        assert_eq!(uptime("3725.42 7100.10\n"), Some(Duration::from_secs_f64(3725.42)));
        assert_eq!(uptime(""), None);
    }

    #[test]
    fn tells_link_types_apart() {
        assert_eq!(link_type("phy0-sta0", "DEVTYPE=wlan\nINTERFACE=phy0-sta0\n", Some(1), false), LinkType::Wifi);
        assert_eq!(link_type("wlan0", "", Some(1), true), LinkType::Wifi);
        assert_eq!(link_type("wwan0", "DEVTYPE=wwan\n", Some(519), false), LinkType::Cellular);
        assert_eq!(link_type("usb0", "", Some(1), false), LinkType::Cellular);
        assert_eq!(link_type("pppoe-wan", "", Some(512), false), LinkType::Ethernet);
        assert_eq!(link_type("eth0.2", "DEVTYPE=vlan\n", Some(1), false), LinkType::Ethernet);
        assert_eq!(link_type("wg0", "DEVTYPE=wireguard\n", Some(65534), false), LinkType::Other);
    }

    #[test]
    fn battery_only_when_nothing_else_powers_the_machine() {
        let s = |k: &str, online: Option<&str>, status: Option<&str>| (k.to_string(), online.map(str::to_string), status.map(str::to_string));
        assert!(on_battery(&[s("Battery", None, Some("Discharging"))]));
        assert!(!on_battery(&[s("Battery", None, Some("Discharging")), s("Mains", Some("1"), None)]));
        assert!(!on_battery(&[s("Battery", None, Some("Charging")), s("Mains", Some("0"), None)]));
        assert!(!on_battery(&[]));
    }

    #[test]
    fn reads_tcp_info_fields_at_their_offsets() {
        let mut buf = vec![0u8; 232];
        let put32 = |b: &mut Vec<u8>, o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_ne_bytes());
        let put64 = |b: &mut Vec<u8>, o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_ne_bytes());
        put32(&mut buf, 68, 31_500);
        put32(&mut buf, 100, 7);
        put64(&mut buf, 120, 1_000);
        put64(&mut buf, 128, 9_000_000);
        put32(&mut buf, 136, 800);
        put32(&mut buf, 140, 6_500);
        put64(&mut buf, 200, 1_200_000);
        put64(&mut buf, 208, 10_500);
        let s = tcp_info(&buf).unwrap();
        assert_eq!((s.srtt_ms, s.tx_retrans_packets, s.rx_bytes, s.tx_packets, s.rx_packets), (31.5, 7, 9_000_000, 800, 6_500));
        assert_eq!((s.tx_bytes, s.tx_retrans_bytes, s.rx_out_of_order_bytes), (1_200_000, 10_500, None));
        // an older kernel without tcpi_bytes_sent: bytes acked instead
        let old = tcp_info(&buf[..160]).unwrap();
        assert_eq!((old.tx_bytes, old.tx_retrans_bytes), (1_000, 0));
        assert!(tcp_info(&buf[..100]).is_none());
    }
}
