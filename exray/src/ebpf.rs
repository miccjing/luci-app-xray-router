use crate::{abi::{FlowKey, FlowValue, ABI_VERSION}, Result};
unsafe impl aya::Pod for FlowKey {}
unsafe impl aya::Pod for FlowValue {}
use aya::{
    maps::{lpm_trie::Key, Array, HashMap, LpmTrie, PerCpuArray, PerCpuHashMap},
    programs::{
        tc::{SchedClassifierLink, TcAttachOptions},
        LinkOrder, SchedClassifier, TcAttachType,
    },
    Ebpf,
};
use serde_json::{json, Value};
use std::{ffi::CString, time::Duration};

pub struct Engine {
    bpf: Ebpf,
    _ingress: SchedClassifierLink,
    _egress: SchedClassifierLink,
}
pub fn verify(path: &str) -> Result<()> {
    let mut bpf = Ebpf::load_file(path)?;
    let program: &mut SchedClassifier = bpf
        .program_mut("exray_ingress")
        .ok_or("missing classifier")?
        .try_into()?;
    program.load()?;
    println!("eBPF verifier accepted classifier");
    Ok(())
}
pub fn release() -> Result<()> {
    let _ = std::fs::remove_file("/var/run/exray/tcx-state.json");
    Ok(())
}

impl Engine {
    pub fn attach(interface: &str, config: &Value) -> Result<Self> {
        let object = std::env::var("EXRAY_EBPF_OBJECT")
            .unwrap_or_else(|_| "/usr/lib/exray/exray-ebpf.o".into());
        release()?;
        let engine = Self::attach_at(interface, &object, config)?;
        crate::atomic("/var/run/exray/tcx-state.json", &serde_json::to_vec(&json!({"pid": std::process::id(), "backend": if crate::socket_backend() { "tcx-xray-rust-socket" } else { "tcx-rust-tun" }}))?)?;
        Ok(engine)
    }
    fn attach_at(interface: &str, object: &str, config: &Value) -> Result<Self> {
        if interface.is_empty()
            || interface == "exray0"
            || interface == "lo"
            || !interface
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        {
            return Err("invalid LAN interface".into());
        }
        let socket_mode = crate::socket_backend();
        let tun = CString::new("exray0")?;
        let mut index = 0;
        for _ in 0..if socket_mode { 0 } else { 50 } {
            index = unsafe { libc::if_nametoindex(tun.as_ptr()) };
            if index != 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !socket_mode && index == 0 {
            return Err("Xray TUN interface did not appear".into());
        }
        let mut bpf = Ebpf::load_file(object)?;
        for section in crate::sections("acl") {
            let action = match crate::get(&format!("{section}.action")).as_str() {
                "direct" => 0u32,
                "block" => 2u32,
                _ => return Err("invalid access action".into()),
            };
            let source = crate::get(&format!("{section}.source"));
            let mac = crate::get(&format!("{section}.mac"));
            if source.is_empty() && mac.is_empty() {
                return Err("access rule needs source CIDR or MAC".into());
            }
            if !source.is_empty() {
                match source.parse::<ipnet::IpNet>()? {
                    ipnet::IpNet::V4(net) => LpmTrie::<_, u32, u32>::try_from(
                        bpf.map_mut("SOURCE4").ok_or("source map missing")?,
                    )?
                    .insert(
                        &Key::new(
                            u32::from(net.prefix_len()),
                            u32::from_ne_bytes(net.network().octets()),
                        ),
                        action,
                        0,
                    )?,
                    ipnet::IpNet::V6(net) => LpmTrie::<_, [u8; 16], u32>::try_from(
                        bpf.map_mut("SOURCE6").ok_or("source map missing")?,
                    )?
                    .insert(
                        &Key::new(u32::from(net.prefix_len()), net.network().octets()),
                        action,
                        0,
                    )?,
                }
            }
            if !mac.is_empty() {
                let bytes: Vec<u8> = mac
                    .split(':')
                    .map(|s| u8::from_str_radix(s, 16))
                    .collect::<std::result::Result<_, _>>()?;
                let key: [u8; 6] = bytes.try_into().map_err(|_| "invalid MAC address")?;
                HashMap::<_, [u8; 6], u32>::try_from(
                    bpf.map_mut("MACS").ok_or("MAC map missing")?,
                )?
                .insert(key, action, 0)?;
            }
        }
        let mut addresses = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut addresses) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        let mut current = addresses;
        while !current.is_null() {
            unsafe {
                let entry = &*current;
                if !entry.ifa_addr.is_null() {
                    match (*entry.ifa_addr).sa_family as i32 {
                        libc::AF_INET => ipv4.push((*entry.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr),
                        libc::AF_INET6 => ipv6.push((*entry.ifa_addr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr),
                        _ => {}
                    }
                }
                current = entry.ifa_next;
            }
        }
        unsafe { libc::freeifaddrs(addresses) };
        let mut map = LpmTrie::<_, u32, u32>::try_from(bpf.map_mut("DIRECT4").ok_or("missing IPv4 trie")?)?;
        for address in ipv4 { map.insert(&Key::new(32, address), 1, 0)?; }
        let mut map = LpmTrie::<_, [u8; 16], u32>::try_from(bpf.map_mut("DIRECT6").ok_or("missing IPv6 trie")?)?;
        for address in ipv6 { map.insert(&Key::new(128, address), 1, 0)?; }
        if socket_mode {
            Array::<_, u32>::try_from(bpf.map_mut("SOCKET_MODE").ok_or("missing SOCKET_MODE map")?)?
                .set(0, 1, 0)?;
        } else {
            Array::<_, u32>::try_from(bpf.map_mut("TARGET").ok_or("missing TARGET map")?)?
                .set(0, index, 0)?;
        }
        install_ip_direct(&mut bpf, config)?;
        let mut attach = |name, direction| -> Result<SchedClassifierLink> {
            let program: &mut SchedClassifier = bpf.program_mut(name).ok_or("missing classifier")?.try_into()?;
            program.load()?;
            let id = program.attach_with_options(interface, direction,
                TcAttachOptions::TcxOrder(LinkOrder::default()))?;
            Ok(program.take_link(id)?)
        };
        let egress = attach("exray_egress", TcAttachType::Egress)?;
        let ingress = attach("exray_ingress", TcAttachType::Ingress)?;
        crate::dns_maps::install(
            bpf.take_map("DNS4").ok_or("missing DNS4 map")?,
            bpf.take_map("DNS6").ok_or("missing DNS6 map")?,
        )?;
        Ok(Self { bpf, _ingress: ingress, _egress: egress })
    }
    pub fn stats(&self) -> Result<Value> {
        let counters =
            PerCpuArray::<_, u64>::try_from(self.bpf.map("COUNTERS").ok_or("missing counters")?)?;
        let mut values = Vec::new();
        for n in 0..7 {
            values.push(counters.get(&n, 0)?.iter().sum::<u64>());
        }
        Ok(json!({"direct_packets":values[0],"direct_bytes":values[1],
            "proxy_packets":values[2],"proxy_bytes":values[3],
            "proxy_upload_bytes":values[3],"proxy_download_bytes":values[6],
            "block_packets":values[4],"block_bytes":values[5]}))
    }
    pub fn connections(&self) -> Result<Value> {
        let flows = PerCpuHashMap::<_, FlowKey, FlowValue>::try_from(self.bpf.map("FLOWS").ok_or("missing flow cache")?)?;
        let mut rows = Vec::new();
        for entry in flows.iter().take(512) {
            let (key, values) = entry?;
            let Some(latest) = values.iter().filter(|value| value.version == ABI_VERSION).max_by_key(|value| value.seen_ns) else { continue; };
            let address = |bytes: [u8; 16]| {
                if key.family == 4 {
                    std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()
                } else {
                    std::net::Ipv6Addr::from(bytes).to_string()
                }
            };
            rows.push(json!({"source":address(key.source),"destination":address(key.destination),
                "source_port":u16::from_be(key.source_port),"destination_port":u16::from_be(key.destination_port),
                "family":key.family,"protocol":key.protocol,"action":latest.action,"state":latest.state,
                "packets":values.iter().map(|value| value.packets).sum::<u64>(),
                "bytes":values.iter().map(|value| value.bytes).sum::<u64>()}));
        }
        Ok(json!({"available":true,"connections":rows}))
    }

}


fn install_ip_direct(bpf: &mut Ebpf, config: &Value) -> Result<()> {
    for (protocol, prefix) in [("tcp", "IP_TCP"), ("udp", "IP_UDP")] {
        let decisions = crate::ip_direct::compile(config, protocol);
        {
            let mut table = LpmTrie::<_, u32, u32>::try_from(
                bpf.map_mut(&format!("{prefix}4")).ok_or("missing IPv4 policy trie")?,
            )?;
            for (network, direct) in &decisions {
                if let ipnet::IpNet::V4(net) = network {
                    table.insert(&Key::new(u32::from(net.prefix_len()), u32::from_ne_bytes(net.network().octets())), u32::from(*direct), 0)?;
                }
            }
        }
        let mut table = LpmTrie::<_, [u8; 16], u32>::try_from(
            bpf.map_mut(&format!("{prefix}6")).ok_or("missing IPv6 policy trie")?,
        )?;
        for (network, direct) in &decisions {
            if let ipnet::IpNet::V6(net) = network {
                table.insert(&Key::new(u32::from(net.prefix_len()), net.network().octets()), u32::from(*direct), 0)?;
            }
        }
    }
    Ok(())
}
