use crate::{rust_tun::INTERFACE, Result};
use std::{fs, path::Path};
const FILE: &str = "/var/run/xray-router/nft/forward.nft";
const OWNER: &str = "# Managed by xray-router: TUN return traffic\n";
const DNS_REDIRECT: &str = "/var/run/xray-router/nft/dstnat.nft";
const DNS_INPUT: &str = "/var/run/xray-router/nft/input.nft";
const INCLUDES: [&str; 3] = [FILE, DNS_REDIRECT, DNS_INPUT];

pub fn release() -> Result<()> {
    let mut changed = false;
    for path in INCLUDES {
        if fs::read(path).is_ok_and(|bytes| bytes.starts_with(OWNER.as_bytes())) {
            fs::remove_file(path)?;
            changed = true;
        }
    }
    if changed { crate::command("/sbin/fw4", &["reload"])?; }
    Ok(())
}

pub struct Network {
    keep_on_failure: bool,
}
impl Network {
    pub fn clean_stop(&mut self) {
        self.keep_on_failure = false;
    }
}
fn rule(interface: &str) -> Result<String> {
    if interface.is_empty()
        || interface.len() > 15
        || !interface
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        || ["lo", INTERFACE].contains(&interface)
    {
        return Err("invalid LAN interface".into());
    }
    Ok(format!("{OWNER}insert rule inet fw4 forward iifname \"{INTERFACE}\" oifname \"{interface}\" counter accept comment \"xray-router TUN return\"\n"))
}
impl Network {
    pub fn install(interface: &str, dns_port: u16) -> Result<Self> {
        let forward = rule(interface)?;
        if dns_port == 53 { return Err("internal DNS port must differ from port 53".into()); }
        for path in INCLUDES {
            if fs::read(path).is_ok_and(|bytes| !bytes.starts_with(OWNER.as_bytes())) {
                return Err("firewall include path is not owned by xray-router".into());
            }
        }
        let redirect = format!("{OWNER}iifname \"{interface}\" meta l4proto {{ tcp, udp }} th dport 53 redirect to :{dns_port}\n");
        let input = format!("{OWNER}iifname \"{interface}\" ct status dnat meta l4proto {{ tcp, udp }} th dport {dns_port} accept\niifname != \"lo\" meta l4proto {{ tcp, udp }} th dport {dns_port} drop\n");
        let guard = Self { keep_on_failure: false };
        let includes = [(DNS_REDIRECT, redirect), (DNS_INPUT, input), (FILE, forward)];
        for (path, content) in includes {
            fs::create_dir_all(Path::new(path).parent().ok_or("invalid firewall path")?)?;
            crate::atomic(path, content.as_bytes())?;
        }
        crate::command("/sbin/fw4", &["check"])?;
        let action = if crate::command("/usr/sbin/nft", &["list", "table", "inet", "fw4"]).is_ok() {
            "reload"
        } else {
            "start"
        };
        crate::command("/sbin/fw4", &[action])?;
        Ok(guard)
    }
}
impl Drop for Network {
    fn drop(&mut self) { if !self.keep_on_failure { let _ = release(); } }
}
#[cfg(test)]
mod tests {
    #[test]
    fn firewall_identifiers_are_restricted() {
        assert!(super::rule("br-lan")
            .unwrap()
            .contains("oifname \"br-lan\""));
        assert!(super::rule("br-lan\" accept").is_err());
        assert!(super::rule("lo").is_err());
    }
}
