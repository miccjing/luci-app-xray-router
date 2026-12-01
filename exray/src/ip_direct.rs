use ipnet::IpNet;
use serde_json::Value;
use std::collections::HashMap;

pub const MAP_CAPACITY: usize = 131_072;

// Each entry stores the decision of the earliest matching rule, including
// ancestors. This preserves rule order despite the kernel's longest match.
pub type Decisions = Vec<(IpNet, bool)>;

pub fn compile(config: &Value, protocol: &str) -> Decisions {
    let Some(rules) = config["routing"]["rules"].as_array() else {
        return Vec::new();
    };
    let mut prefixes = HashMap::new();
    for (priority, rule) in rules.iter().enumerate() {
        let Some(fields) = rule.as_object() else { break };
        if let Some(inbound) = rule.get("inboundTag") {
            let Some(tags) = inbound.as_array() else { break };
            if !tags.iter().all(Value::is_string) { break; }
            if !tags.iter().any(|tag| tag.as_str() == Some("tun")) { continue; }
        }
        if let Some(network) = rule.get("network") {
            let Some(network) = network.as_str() else { break };
            if !network.split(',').any(|name| name == protocol) { continue; }
        }
        if fields.keys().any(|key| !matches!(key.as_str(),
            "type" | "inboundTag" | "network" | "ip" | "outboundTag" | "balancerTag"
        )) {
            // A domain or port condition may take precedence over later IP rules.
            break;
        }
        let Some(addresses) = rule["ip"].as_array() else { break };
        let direct = rule["outboundTag"] == "direct" && rule.get("balancerTag").is_none();
        let Ok(networks) = expand(addresses) else { break };
        for network in networks {
            prefixes.entry(network.trunc()).or_insert((priority, direct));
        }
        if prefixes.len() > MAP_CAPACITY {
            // Fall back to the core rather than publishing a truncated policy.
            return Vec::new();
        }
    }
    let mut ordered: Vec<_> = prefixes.keys().copied().collect();
    ordered.sort_unstable_by_key(IpNet::prefix_len);
    for network in &ordered {
        let mut decision = prefixes[network];
        for length in (0..network.prefix_len()).rev() {
            let Ok(parent) = IpNet::new(network.addr(), length) else { continue };
            if let Some(ancestor) = prefixes.get(&parent.trunc()) {
                decision = decision.min(*ancestor);
                break;
            }
        }
        prefixes.insert(*network, decision);
    }
    ordered.into_iter().map(|network| (network, prefixes[&network].1)).collect()
}

fn expand(values: &[Value]) -> crate::Result<Vec<IpNet>> {
    let mut networks = Vec::new();
    for value in values {
        let text = value.as_str().ok_or("invalid IP matcher")?;
        if let Some(code) = text.strip_prefix("geoip:") {
            networks.extend(crate::geodata::ips(code)?);
        } else if let Ok(network) = text.parse::<IpNet>() {
            networks.push(network);
        } else {
            networks.push(IpNet::from(text.parse::<std::net::IpAddr>()?));
        }
    }
    Ok(networks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn direct(config: &Value, protocol: &str, address: &str) -> bool {
        let address: std::net::IpAddr = address.parse().unwrap();
        compile(config, protocol).into_iter()
            .filter(|(network, _)| network.contains(&address))
            .max_by_key(|(network, _)| network.prefix_len())
            .is_some_and(|(_, direct)| direct)
    }

    #[test]
    fn earlier_prefix_wins_over_longer_prefix() {
        let config = json!({"routing":{"rules":[
            {"ip":["198.51.100.0/24"],"outboundTag":"proxy"},
            {"ip":["198.51.100.5","203.0.113.0/24"],"outboundTag":"direct"},
            {"ip":["203.0.113.9"],"outboundTag":"block"}
        ]}});
        assert!(!direct(&config, "tcp", "198.51.100.5"));
        assert!(direct(&config, "tcp", "203.0.113.9"));
    }

    #[test]
    fn unknown_matcher_is_a_barrier_for_its_protocol_only() {
        let config = json!({"routing":{"rules":[
            {"inboundTag":["dns-proxy"],"outboundTag":"proxy"},
            {"network":"udp","port":"443","outboundTag":"block"},
            {"ip":["2001:db8::/32"],"outboundTag":"direct"},
            {"domain":["domain:example.com"],"outboundTag":"proxy"},
            {"ip":["203.0.113.0/24"],"outboundTag":"direct"}
        ]}});
        assert!(direct(&config, "tcp", "2001:db8::1"));
        assert!(!direct(&config, "udp", "2001:db8::1"));
        assert!(!direct(&config, "tcp", "203.0.113.1"));
    }
}
