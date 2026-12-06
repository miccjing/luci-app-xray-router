mod dns_maps;
mod rust_tun;
use serde_json::{json, Value};
mod abi;
mod bootstrap;
mod dns;
mod dns_cache;
mod dns_transport;
mod ebpf;
mod geodata;
mod health;
mod network;
mod node;
mod quic_dns;
mod recovery;
mod routing;
mod subscription;
mod system;
mod ip_direct;
use std::{
    env, fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const RUN: &str = "/var/run/xray-router";
const SWITCH_SOCKET: &str = "/var/run/xray-router/switch.sock";
struct ManagedChild(std::process::Child, Option<thread::JoinHandle<()>>);
impl std::ops::Deref for ManagedChild {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for ManagedChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for ManagedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if let Some(worker) = self.1.take() {
            let _ = worker.join();
        }
    }
}
fn xray_command() -> Command {
    let mut command = Command::new("/usr/bin/xray-rust");
    command.current_dir(geodata::DIRECTORY);
    command
}

fn spawn_core(path: &str, use_tun: bool) -> Result<ManagedChild> {
    use std::os::unix::process::CommandExt;
    let parent = unsafe { libc::getpid() };
    use std::os::fd::AsRawFd;
    let tun = if use_tun {
        Some(rust_tun::open()?)
    } else {
        None
    };
    let tun_fd = tun.as_ref().map(AsRawFd::as_raw_fd);
    let mut core = xray_command();
    if let Some(fd) = tun_fd {
        core.env("XRAY_TUN_FD", fd.to_string())
            .env("XRAY_TUN_FD_PACKET_FORMAT", "raw-ip")
            .env("XRAY_TUN_FD_CLOSE_POLICY", "owned");
    }
    let (stdout, stderr, log_worker) = system::capture_core_logs()?;
    core.args(["run", "-config", path])
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    unsafe {
        core.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) < 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(fd) = tun_fd {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::getppid() != parent {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    Ok(ManagedChild(core.spawn()?, Some(log_worker)))
}

fn uci_command() -> Command {
    let mut query = Command::new("uci");
    if let Ok(directory) = env::var("XRAY_ROUTER_UCI_DIR") {
        query.args(["-c", &directory]);
    }
    query
}
fn uci_output(args: &[&str]) -> String {
    uci_command().args(args).output().ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default()
}
fn get(key: &str) -> String {
    let value = uci_output(&["-q", "get", &format!("xray-router.{key}")]);
    let value = value.trim();
    if value.is_empty() && key == "main.lan_interface" {
        "br-lan".to_owned()
    } else {
        value.to_owned()
    }
}
fn command(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program).args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{program} {} failed ({}): {}", args.first().unwrap_or(&""), output.status,
            stderr.trim()).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}
fn sections(kind: &str) -> Vec<String> {
    uci_output(&["-q", "show", "xray-router"])
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(_, value)| *value == kind)
        .filter_map(|(name, _)| name.strip_prefix("xray-router.").map(str::to_owned))
        .collect()
}
fn number(key: &str, default: u16) -> Result<u16> {
    let v = get(key);
    let n = if v.is_empty() { default } else { v.parse()? };
    if n == 0 {
        return Err("port must not be zero".into());
    }
    Ok(n)
}
fn node_outbound(node: &str) -> Result<Value> {
    if let Some(selector) = node.strip_prefix('@') {
        let (source, hash) = selector.split_once(":hash_").ok_or("invalid node selector")?;
        if hash.len() != 32 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid node hash".into());
        }
        if source != "imported"
            && !source.strip_prefix("subscription_").is_some_and(|id| {
                !id.is_empty()
                    && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    && get(id) == "subscription"
            })
        {
            return Err("invalid node source".into());
        }
        let custom = get(&format!("{source}_hash_{hash}.outbound"));
        if !custom.is_empty() {
            return Ok(serde_json::from_str(&custom)?);
        }
        let bytes = subscription::read_snapshot(source).map_err(|error| {
            if source != "imported" && error.kind() == io::ErrorKind::NotFound {
                return Box::new(subscription::MissingSnapshot(source.to_owned())) as Box<dyn std::error::Error>;
            }
            Box::new(error)
        })?;
        let snapshot: Value = serde_json::from_slice(&bytes)?;
        let nodes = snapshot["nodes"].as_array().ok_or("invalid node snapshot")?;
        for node in nodes {
            if node::fingerprint(node)? == hash {
                return Ok(node.clone());
            }
        }
        let mut matching = nodes.iter().filter(|node| node::previous_share_ids(node).is_ok_and(|ids| ids.iter().any(|id| id == hash)));
        if let Some(node) = matching.next().filter(|_| matching.next().is_none()) {
            return Ok(node.clone());
        }
        if source != "imported" && !subscription::has_runtime_snapshot(source) {
            return Err(subscription::MissingSnapshot(source.to_owned()).into());
        }
        return Err("selected subscription node is no longer present".into());
    }
    if node.is_empty() || !node.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        return Err("invalid proxy node name".into());
    }
    let members = get(&format!("{node}.chain_members"));
    if let Some(first) = members.split_whitespace().next() {
        if first == node || !get(&format!("{}.chain_members", node_section(first))).is_empty() {
            return Err("nested proxy chains are unsupported".into());
        }
        return node_outbound(first);
    }
    Ok(serde_json::from_str(&get(&format!("{node}.outbound")))?)
}

fn node_section(id: &str) -> String {
    id.strip_prefix('@').map_or_else(|| id.to_owned(), |id| id.replace(':', "_"))
}

fn validate_node(id: &str, outbound: &Value) -> Result<()> {
    if !node::supported(outbound["protocol"].as_str().unwrap_or("")) || !outbound["settings"].is_object()
        || outbound.get("proxySettings").is_some()
    {
        return Err(format!("invalid outbound for node {id}").into());
    }
    Ok(())
}

fn validate_front_proxy(id: &str, outbound: &Value) -> Result<()> {
    let stream = &outbound["streamSettings"];
    let sockopt = &stream["sockopt"];
    if (!stream.is_null() && !stream.is_object()) || (!sockopt.is_null() && !sockopt.is_object())
        || sockopt["dialerProxy"].as_str().is_some_and(|tag| !tag.is_empty())
    {
        return Err(format!("incompatible stream settings for front proxy on {id}").into());
    }
    if matches!(outbound["protocol"].as_str(), Some("wireguard" | "hysteria" | "masque")) {
        return Err(format!("node {id} does not support a front proxy").into());
    }
    Ok(())
}

fn prepared_node(id: &str, tag: &str, upstreams: &mut Vec<Value>) -> Result<Value> {
    let members = get(&format!("{}.chain_members", node_section(id)));
    let explicit = !members.is_empty();
    let mut chain = if explicit {
        let ids: Vec<_> = members.split_whitespace().collect();
        let unique: std::collections::HashSet<_> = ids.iter().copied().collect();
        if !(2..=8).contains(&ids.len()) || unique.len() != ids.len() || unique.contains(id) {
            return Err(format!("chain {id} requires two to eight distinct nodes").into());
        }
        ids.into_iter().rev().map(|member| {
            if !get(&format!("{}.chain_members", node_section(member))).is_empty()
                || !get(&format!("{}.front_proxy", node_section(member))).is_empty()
            {
                return Err(format!("chain {id} cannot contain another chain").into());
            }
            Ok((member.to_owned(), node_outbound(member)?))
        }).collect::<Result<Vec<_>>>()?
    } else {
        vec![(id.to_owned(), node_outbound(id)?)]
    };
    for (index, (member, outbound)) in chain.iter().enumerate() {
        validate_node(member, outbound)?;
        if explicit && index + 1 < chain.len() {
            validate_front_proxy(member, outbound)?;
        }
    }
    loop {
        let (current, outbound) = chain.last().unwrap();
        validate_node(current, outbound)?;
        let next = get(&format!("{}.front_proxy", node_section(current)));
        if next.is_empty() {
            break;
        }
        validate_front_proxy(current, outbound)?;
        if chain.len() == 8 || chain.iter().any(|(id, _)| id == &next) {
            return Err(format!("front proxy chain for {id} contains a cycle or exceeds eight nodes").into());
        }
        if !get(&format!("{}.chain_members", node_section(&next))).is_empty() {
            return Err(format!("front proxy {next} cannot be a chain").into());
        }
        let outbound = node_outbound(&next)
            .map_err(|error| format!("front proxy {next} for {current}: {error}"))?;
        chain.push((next, outbound));
    }
    let mut next_tag = None;
    for (index, (_, mut outbound)) in chain.into_iter().enumerate().rev() {
        let outbound_tag = if index == 0 { tag.to_owned() } else { format!("front_{tag}_{index}") };
        outbound["tag"] = json!(outbound_tag);
        if let Some(next_tag) = next_tag {
            outbound["streamSettings"]["sockopt"]["dialerProxy"] = json!(next_tag);
        } else {
            bootstrap::outbound(&mut outbound)?;
        }
        if index == 0 {
            return Ok(outbound);
        }
        upstreams.push(outbound);
        next_tag = Some(outbound_tag);
    }
    unreachable!("a front proxy chain always includes the requested node")
}

fn dns_active() -> bool {
    !sections("dns_rule").is_empty() || get("main.ebpf_enabled") == "1"
}
fn dns_proxy_port() -> Result<u16> {
    let used = [number("main.socks_port",10808)?, number("main.dns_port",1053)?];
    Ok((10810..=10813).find(|p| !used.contains(p)).unwrap())
}
fn dns_node_ports() -> Result<std::collections::BTreeMap<String,u16>> {
    let reserved = [number("main.socks_port",10808)?, number("main.dns_port",1053)?, dns_proxy_port()?];
    let mut ports = (10814..=u16::MAX).filter(|p| !reserved.contains(p));
    let mut nodes = std::collections::BTreeMap::new();
    for section in sections("dns_rule") {
        let path = get(&format!("{section}.path"));
        if let Some(id) = path.strip_prefix("node:") {
            if !nodes.contains_key(id) { nodes.insert(id.to_owned(), ports.next().ok_or("too many DNS nodes")?); }
        }
    }
    Ok(nodes)
}
fn route_node(
    routes: &mut std::collections::BTreeMap<String, Value>,
    upstreams: &mut Vec<Value>,
    id: &str,
) -> Result<Value> {
    if !routes.contains_key(id) {
        let tag = format!("route_node_{}", routes.len());
        routes.insert(id.to_owned(), prepared_node(id, &tag, upstreams)?);
    }
    Ok(routes[id]["tag"].clone())
}
// Convert the router's local YYYYDDDHHMM clock to a continuous minute count.
fn local_minute(value: &str) -> Option<u64> {
    if value.len() != 11 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let year = value[..4].parse::<u64>().ok()?.checked_sub(1)?;
    let day = value[4..7].parse::<u64>().ok()?;
    let hour = value[7..9].parse::<u64>().ok()?;
    let minute = value[9..].parse::<u64>().ok()?;
    if !(1..=366).contains(&day) || hour >= 24 || minute >= 60 {
        return None;
    }
    let days = year * 365 + year / 4 - year / 100 + year / 400 + day - 1;
    Some(days * 1440 + hour * 60 + minute)
}

fn scheduled_node() -> Result<Option<String>> {
    if get("main.node_schedule_enabled") != "1" {
        return Ok(None);
    }
    let clock = command("date", &["+%Y%j%H%M"])?;
    let now = local_minute(clock.trim()).ok_or("invalid system time")?;
    let manual = local_minute(&get("main.manual_node_minute"));
    let minute = |value: &str| -> Option<u64> {
        if value.len() != 5 { return None; }
        let (hour, minute) = value.split_once(':')?;
        let (hour, minute) = (hour.parse::<u64>().ok()?, minute.parse::<u64>().ok()?);
        (hour < 24 && minute < 60).then_some(hour * 60 + minute)
    };
    let mut selected = None;
    let mut best = 1440;
    for section in sections("node_schedule") {
        let time = minute(&get(&format!("{section}.time"))).ok_or("invalid node schedule time")?;
        let age = (now % 1440 + 1440 - time) % 1440;
        if age < best {
            let node = get(&format!("{section}.node"));
            if node.is_empty() { return Err("missing scheduled node".into()); }
            selected = Some(node);
            best = age;
        }
    }
    if manual.is_some_and(|manual| manual <= now && now - manual <= best) {
        return Ok(None);
    }
    Ok(selected)
}

fn route_ports(value: &str) -> Result<String> {
    let mut ports = Vec::new();
    for item in value.split([',', ' ']).filter(|item| !item.is_empty()) {
        let (start, end) = item.split_once('-').unwrap_or((item, item));
        if ![start, end].iter().all(|port| port.bytes().all(|b| b.is_ascii_digit())) {
            return Err("invalid destination port".into());
        }
        let (start, end) = (start.parse::<u16>()?, end.parse::<u16>()?);
        if start > end { return Err("invalid destination port range".into()); }
        ports.push(if start == end { start.to_string() } else { format!("{start}-{end}") });
    }
    if value.contains(',') && value.split(',').any(|item| item.trim().is_empty()) {
        return Err("empty destination port in list".into());
    }
    Ok(ports.join(","))
}

fn config(scheduled: Option<&str>) -> Result<Value> {
    let group = if scheduled.is_some() { String::new() } else { get("main.group") };
    let mut node = scheduled.map(str::to_owned).unwrap_or_else(|| get("main.node"));
    if node.is_empty() {
        if group
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            node = get(&format!("{group}.members"))
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_owned();
        }
    }
    let has_default = !node.is_empty();
    let mut upstreams = Vec::new();
    let outbound = if has_default {
        prepared_node(&node, "proxy", &mut upstreams)?
    } else {
        json!({"tag":"proxy","protocol":"freedom","settings":{}})
    };
    let mut inbounds = Vec::new();
    if get("main.socks_enabled") == "1" {
        inbounds.push(json!({"tag":"socks","listen":"127.0.0.1",
            "port":number("main.socks_port", 10808)?,"protocol":"socks",
            "settings":{"auth":"noauth","udp":true}}));
    }
    if get("main.ebpf_enabled") == "1" {
        inbounds.push(json!({"tag":"tun","protocol":"tun",
            "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}));
    }
    inbounds.push(json!({"tag":"dns-proxy","listen":"127.0.0.1","port":dns_proxy_port()?,
        "protocol":"socks","settings":{"auth":"noauth","udp":true}}));
    let mut routes = std::collections::BTreeMap::new();
    let mut rules = vec![];
    for section in sections("rule") {
        let action = get(&format!("{section}.action"));
        let tag = if let Some(id) = action.strip_prefix("node:") {
            route_node(&mut routes, &mut upstreams, id)?
        } else if ["proxy", "direct", "block"].contains(&action.as_str()) {
            json!(if action == "proxy" && !has_default { "direct" } else { &action })
        } else {
            return Err(format!("rule {section} has an invalid action").into());
        };
        let mut rule = json!({"type":"field", "outboundTag":tag});
        if get(&format!("{section}.match_all")) == "1" {
            rule["network"] = json!("tcp,udp");
            if action == "proxy" && !group.is_empty() {
                rule.as_object_mut().unwrap().remove("outboundTag");
                rule["balancerTag"] = json!("selected_group");
            }
            rules.push(rule);
            continue;
        }
        for field in ["domain", "ip"] {
            let values: Vec<_> = get(&format!("{section}.{field}"))
                .split_whitespace().map(str::to_owned).collect();
            if !values.is_empty() { rule[field] = json!(values); }
        }
        let port = get(&format!("{section}.port"));
        if !port.is_empty() && port != "any" {
            rule["port"] = json!(route_ports(&port).map_err(|error| format!("{section}: {error}"))?);
        }
        let network = get(&format!("{section}.network"));
        match network.as_str() {
            "" | "any" => {},
            "tcp" | "udp" | "tcp,udp" | "udp,tcp" => rule["network"] = json!(network),
            _ => return Err(format!("{section}: invalid network protocol").into()),
        }
        if rule.as_object().is_some_and(|fields| fields.len() == 2) {
            return Err(format!("rule {section} needs at least one match condition").into());
        }
        rules.push(rule);
    }
    if get("main.ipv6") != "1" {
        rules.insert(
            0,
            json!({"type":"field","ip":["::/0"],"outboundTag":"block"}),
        );
    }
    for (id, port) in dns_node_ports()? {
        let inbound = format!("dns-node-{port}");
        let tag = route_node(&mut routes, &mut upstreams, &id)?;
        inbounds.push(json!({"tag":inbound,"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":true}}));
        rules.insert(0,json!({"type":"field","inboundTag":[inbound],"outboundTag":tag}));
    }
    let mut generated = json!({"log":{"loglevel":"warning"},"inbounds":inbounds,
        "outbounds":[outbound,{"tag":"direct","protocol":"freedom"},
            {"tag":"block","protocol":"blackhole"}],
        "routing":{"domainStrategy":"AsIs","rules":rules}});
    generated["outbounds"].as_array_mut().unwrap().extend(routes.into_values());
    let level = get("main.loglevel");
    if !level.is_empty() {
        if !["debug", "info", "warning", "error", "none"].contains(&level.as_str()) {
            return Err("invalid log level".into());
        }
        generated["log"]["loglevel"] = json!(level);
    }
    if !group.is_empty() {
        if !group
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err("invalid node group".into());
        }
        let members = get(&format!("{group}.members"));
        let mut selectors = vec![];
        for (index, member) in members.split_whitespace().enumerate() {
            if index >= 64 {
                return Err("node group exceeds 64 members".into());
            }
            let tag = format!("group_node_{index}");
            let node = prepared_node(member, &tag, &mut upstreams)?;
            selectors.push(tag);
            generated["outbounds"]
                .as_array_mut()
                .ok_or("invalid outbound list")?
                .push(node);
        }
        if selectors.is_empty() {
            return Err("node group has no members".into());
        }
        let strategy = get(&format!("{group}.strategy"));
        if !["random", "roundRobin", "leastPing", "leastLoad"].contains(&strategy.as_str()) {
            return Err("unsupported node group strategy".into());
        }
        generated["routing"]["balancers"] = json!([{"tag":"selected_group","selector":selectors,
            "strategy":{"type":strategy}}]);
        generated["routing"]["rules"]
            .as_array_mut()
            .ok_or("invalid rules")?
            .push(json!({"type":"field","network":"tcp,udp","balancerTag":"selected_group"}));
        if strategy == "leastLoad" {
            generated["burstObservatory"] = json!({"subjectSelector":selectors,
                "pingConfig":{"destination":"https://www.gstatic.com/generate_204",
                    "interval":"1m","sampling":3,"timeout":"5s"}});
        }
        if strategy == "leastPing" {
            generated["observatory"] = json!({"subjectSelector":selectors,
                "probeURL":"https://www.gstatic.com/generate_204","probeInterval":"1m","enableConcurrency":true});
        }
    }
    if dns_active() {
        let forced = if group.is_empty() {
            json!({"type":"field","inboundTag":["dns-proxy"],"outboundTag":if has_default {"proxy"} else {"direct"}})
        } else {
            json!({"type":"field","inboundTag":["dns-proxy"],"balancerTag":"selected_group"})
        };
        generated["routing"]["rules"].as_array_mut().unwrap().insert(0, forced);
    }
    generated["outbounds"].as_array_mut().unwrap().extend(upstreams);
    let mark = get("main.socket_mark").parse::<u32>().unwrap_or(0);
    if mark != 0 {
        for node in generated["outbounds"]
            .as_array_mut()
            .ok_or("invalid outbounds")?
        {
            if node["protocol"] != "blackhole" {
                node["streamSettings"]["sockopt"]["mark"] = json!(mark);
            }
        }
    }
    Ok(generated)
}
fn atomic(path: &str, bytes: &[u8]) -> Result<()> {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let temp = format!(
        "{path}.{}.{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    );
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
fn validated_candidate(scheduled: Option<&str>) -> Result<String> {
    dns::cache_capacity()?;
    if dns_active() {
        dns::check_rules()?;
        if get("main.socks_enabled") == "1"
            && number("main.dns_port", 1053)? == number("main.socks_port", 10808)?
        {
            return Err("DNS and SOCKS ports must be distinct".into());
        }
    }
    fs::create_dir_all(RUN)?;
    fs::set_permissions(RUN, fs::Permissions::from_mode(0o700))?;
    let candidate = format!("{RUN}/candidate-{}.json", std::process::id());
    atomic(&candidate, &serde_json::to_vec_pretty(&config(scheduled)?)?)?;
    let status = xray_command().args(["config", "check", "--config", &candidate])
        .stdout(Stdio::null()).status();
    match status {
        Ok(status) if status.success() => Ok(candidate),
        failure => {
            let _ = fs::remove_file(candidate);
            failure?;
            Err("Xray rejected configuration; active configuration retained".into())
        }
    }
}

fn prepare(activate: bool, scheduled: Option<&str>) -> Result<String> {
    let candidate = validated_candidate(scheduled)?;
    if !activate {
        fs::remove_file(&candidate)?;
        return Ok(String::new());
    }
    let active = format!("{RUN}/config.json");
    fs::rename(candidate, &active)?;
    Ok(active)
}
fn check_config() -> Result<String> {
    let node = scheduled_node()?;
    let refresh = env::args().nth(2).as_deref() == Some("--refresh-missing");
    let mut refreshed = std::collections::HashSet::new();
    loop {
        let error = match prepare(false, node.as_deref()) {
            Err(error) if refresh => error,
            result => return result,
        };
        let Some(missing) = error.downcast_ref::<subscription::MissingSnapshot>() else {
            return Err(error);
        };
        if !refreshed.insert(missing.0.clone()) {
            return Err(error);
        }
        let section = missing.0.strip_prefix("subscription_").ok_or("invalid subscription snapshot source")?;
        tokio::runtime::Runtime::new()?.block_on(subscription::update_selected(section))?;
    }
}

fn wait_for_core(child: &mut ManagedChild, listener: std::net::SocketAddr) -> Result<()> {
    for _ in 0..20 {
        if child.try_wait()?.is_some() {
            return Err("Xray exited during startup".into());
        }
        if std::net::TcpStream::connect_timeout(&listener, Duration::from_millis(100)).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("Xray readiness listener did not become ready".into())
}
fn attach_capture(path: &str) -> Result<Option<ebpf::Engine>> {
    if get("main.ebpf_enabled") != "1" {
        return Ok(None);
    }
    let config = serde_json::from_slice(&fs::read(path)?)?;
    Ok(Some(ebpf::Engine::attach(&get("main.lan_interface"), &config)?))
}

fn launch_replacement(path: &str, listener: std::net::SocketAddr)
    -> Result<(ManagedChild, Option<ebpf::Engine>)>
{
    let mut child = spawn_core(path, get("main.ebpf_enabled") == "1")?;
    wait_for_core(&mut child, listener)?;
    let engine = attach_capture(path)?;
    Ok((child, engine))
}

fn node_selection(scheduled: Option<&str>) -> (String, String) {
    match scheduled {
        Some(node) => (node.to_owned(), String::new()),
        None => (get("main.node"), get("main.group")),
    }
}

fn active_state(selection: &(String, String), scheduled: bool) -> Result<system::Ready> {
    let (node, group) = selection;
    system::Ready::new(if group.is_empty() { node } else { "" }, group, scheduled)
}

fn without_node_selection(config: &str) -> Vec<&str> {
    config.lines().filter(|line| {
        !matches!(line.split_once('=').map(|(key, _)| key), Some(
            "xray-router.main.node" | "xray-router.main.group" | "xray-router.main.manual_node_minute"
        ))
    }).collect()
}

fn request_node_switch() -> Result<bool> {
    let mut socket = match UnixStream::connect(SWITCH_SOCKET) {
        Ok(socket) => socket,
        Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) =>
            return Ok(false),
        Err(error) => return Err(error.into()),
    };
    socket.set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut status = [0];
    socket.read_exact(&mut status)?;
    match status[0] {
        b'0' => Ok(true),
        b'3' => Ok(false),
        _ => Err("node switch failed; see Xray Router logs".into()),
    }
}

fn run() -> Result<()> {
    use std::os::fd::AsRawFd;
    fs::create_dir_all(RUN)?;
    fs::set_permissions(RUN, fs::Permissions::from_mode(0o700))?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(format!("{RUN}/service.lock"))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("another xray-router instance is already running".into());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let mut recovery = recovery::Recovery::begin();
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(sig, Arc::clone(&stop))?;
    }
    let mut applied_config = uci_output(&["-q", "-X", "show", "xray-router"]);
    let mut scheduled = scheduled_node()?;
    let mut selection = node_selection(scheduled.as_deref());
    let path = prepare(true, scheduled.as_deref())?;
    let runtime = tokio::runtime::Runtime::new()?;
    let mut child = spawn_core(&path, get("main.ebpf_enabled") == "1")?;
    let interval = get("main.subscription_interval")
        .parse::<u64>()
        .unwrap_or(0);
    let _subscription_task = if interval >= 300 {
        Some(runtime.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(interval.min(7 * 86400))).await;
                match subscription::update().await {
                    Ok(()) => system::event("subscription_updated"),
                    Err(error) => system::event_detail("subscription_update_failed", &error.to_string()),
                }
            }
        }))
    } else {
        None
    };
    let dns = if dns_active() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = runtime.spawn(async { dns::serve(tx).await.map_err(|e| e.to_string()) });
        runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(10), rx).await })?
            .map_err(|_| "DNS engine failed during startup")?;
        Some(task)
    } else {
        None
    };
    let _ = fs::remove_file(format!("{RUN}/connections.json"));
    let mut tick = 0u64;
    let mut last_traffic = None;
    let api = std::net::SocketAddr::from(([127, 0, 0, 1], dns_proxy_port()?));
    wait_for_core(&mut child, api)?;
    let mut network = if get("main.ebpf_enabled") == "1" {
        Some(network::Network::install(&get("main.lan_interface"),
            number("main.dns_port", 1053)?)?)
    } else { None };
    let mut engine = attach_capture(&path)?;
    recovery.commit()?;
    let _ = fs::remove_file(SWITCH_SOCKET);
    let switch_socket = UnixListener::bind(SWITCH_SOCKET)?;
    switch_socket.set_nonblocking(true)?;
    let mut ready = Some(active_state(&selection, scheduled.is_some())?);
    let mut next_schedule_check = std::time::Instant::now() + Duration::from_secs(15);
    system::event_detail("service_started", if engine.is_some() {
        "TCX + xray-rust TUN"
    } else {
        "xray-rust"
    });
    while !stop.load(Ordering::Relaxed) {
        if child.try_wait()?.is_some() {
            system::event("xray_exited");
            return Err("Xray exited; procd will recover the service".into());
        }
        if dns.as_ref().is_some_and(|task| task.is_finished()) {
            system::event("dns_exited");
            let _ = child.kill();
            let _ = child.wait();
            return Err("DNS engine stopped".into());
        }
        let mut request = match switch_socket.accept() {
            Ok((socket, _)) => Some(socket),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
            Err(error) => return Err(error.into()),
        };
        let manual = request.is_some();
        if manual || std::time::Instant::now() >= next_schedule_check {
            next_schedule_check = std::time::Instant::now() + Duration::from_secs(15);
            let current_config = manual.then(|| uci_output(&["-q", "-X", "show", "xray-router"]));
            if let Some(current) = &current_config {
                if current.is_empty() || applied_config.is_empty() || *current == applied_config
                    || without_node_selection(current) != without_node_selection(&applied_config)
                {
                    if let Some(mut socket) = request.take() {
                        let _ = socket.write_all(b"3");
                    }
                    continue;
                }
            }
            let event = if manual { "manual_node_switched" } else { "scheduled_node_switched" };
            let failure = if manual { "manual_node_switch_failed" } else { "scheduled_node_switch_failed" };
            let mut reply = b"0";
            let next = scheduled_node().and_then(|next| {
                let next_selection = node_selection(next.as_deref());
                if next == scheduled && (!manual || next_selection == selection) {
                    return Ok(None);
                }
                let candidate = validated_candidate(next.as_deref())?;
                if current_config.as_ref().is_some_and(|current|
                    uci_output(&["-q", "-X", "show", "xray-router"]) != *current)
                {
                    let _ = fs::remove_file(candidate);
                    return Err("settings changed during node switch".into());
                }
                Ok(Some((candidate, next, next_selection)))
            });
            match next {
                Ok(Some((candidate, next, next_selection))) => {
                    // The child owns its TUN FD and listener ports. Keep the
                    // manager and DNS alive while replacing the child.
                    drop(ready.take());
                    drop(engine.take());
                    let _ = child.kill();
                    let switched = child.wait().map_err(Into::into)
                        .and_then(|_| launch_replacement(&candidate, api))
                        .and_then(|replacement| {
                            fs::rename(&candidate, &path)?;
                            Ok(replacement)
                        });
                    match switched {
                        Ok(replacement) => {
                            (child, engine) = replacement;
                            last_traffic = None;
                            scheduled = next;
                            selection = next_selection;
                            system::event(event);
                        }
                        Err(error) => {
                            let _ = fs::remove_file(&candidate);
                            reply = b"1";
                            system::event_detail(failure, &error.to_string());
                            (child, engine) = launch_replacement(&path, api)
                                .map_err(|error| format!("could not restore previous core after scheduled switch: {error}"))?;
                            next_schedule_check += Duration::from_secs(45);
                        }
                    }
                    ready = Some(active_state(&selection, scheduled.is_some())?);
                }
                Ok(None) => {}
                Err(error) => {
                    reply = b"1";
                    system::event_detail(failure, &error.to_string());
                    next_schedule_check += Duration::from_secs(45);
                }
            }
            if let Some(mut socket) = request {
                if reply == b"0" {
                    applied_config = current_config.unwrap();
                }
                let _ = socket.write_all(reply);
            }
        }
        if tick.is_multiple_of(20) {
            let mut stats = engine.as_ref().map(|engine| engine.stats()).transpose()
                .unwrap_or_else(|_| Some(json!({"statistics_error":true}))).unwrap_or_else(|| json!({}));
            if let Some(engine) = engine.as_ref() {
                let _ = atomic(&format!("{RUN}/connections.json"),
                    &serde_json::to_vec(&engine.connections().unwrap_or_else(|_| json!({"available":false,"connections":[]})))?);
            }
            if let (Some(upload), Some(download)) =
                (stats["proxy_upload_bytes"].as_u64(), stats["proxy_download_bytes"].as_u64())
            {
                let now = std::time::Instant::now();
                let (up_rate, down_rate) = last_traffic.map_or((0, 0), |(time, up, down)| {
                    let elapsed = now.duration_since(time).as_secs_f64().max(0.001);
                    ((upload.checked_sub(up).unwrap_or(0) as f64 / elapsed) as u64,
                     (download.checked_sub(down).unwrap_or(0) as f64 / elapsed) as u64)
                });
                last_traffic = Some((now, upload, download));
                stats["proxy_upload_bytes_per_second"] = json!(up_rate);
                stats["proxy_download_bytes_per_second"] = json!(down_rate);
            }
            stats["dns_paths"] = dns::path_statistics();
            stats["dns_queries"] = json!(dns::QUERIES.load(Ordering::Relaxed));
            stats["dns_failures"] = json!(dns::FAILURES.load(Ordering::Relaxed));
            stats["dns_cache_hits"] = json!(dns::CACHE_HITS.load(Ordering::Relaxed));
            let _ = atomic(
                &format!("{RUN}/statistics.json"),
                &serde_json::to_vec(&stats)?,
            );
        }
        tick += 1;
        thread::sleep(Duration::from_millis(250));
    }
    drop(ready);
    let _ = fs::remove_file(SWITCH_SOCKET);
    if let Some(network) = network.as_mut() { network.clean_stop(); }
    // Reap the dedicated child before procd stops this instance.
    let _ = child.kill();
    child.wait()?;
    let _ = fs::remove_file(format!("{RUN}/connections.json"));
    system::event("service_stopped");
    Ok(())
}
fn main() {
    let action = env::args().nth(1).unwrap_or_else(|| "help".into());
    let result = match action.as_str() {
        "switch-node" => match request_node_switch() {
            Ok(true) => Ok(()),
            Ok(false) => std::process::exit(3),
            Err(error) => Err(error),
        },
        "run" => run().inspect_err(|error| {
            system::event_detail("service_failed", &error.to_string());
        }),
        "node-test" => health::test(),
        "node-ping" => health::ping(),
        "node-get" => (|| -> Result<()> {
            let request: Value = serde_json::from_reader(io::stdin().lock())?;
            println!("{}", node_outbound(request["node"].as_str().ok_or("missing node")?)?);
            Ok(())
        })(),
        "node-list" => subscription::list().map(|value|println!("{value}")),
        "release" => ebpf::release().and(network::release()),
        "dns-upstream" => (|| -> Result<()> {
            use hickory_proto::{
                op::{Message, Query},
                rr::{Name, RecordType},
            };
            let upstream: dns_transport::Upstream =
                env::args().nth(2).ok_or("upstream URL required")?.parse()?;
            let name = env::args().nth(3).unwrap_or_else(|| "example.com".into());
            let proxy = env::args().nth(4).map(|s| s.parse::<u16>()).transpose()?;
            let mut message = Message::new();
            message
                .set_id(12345)
                .set_recursion_desired(true)
                .add_query(Query::query(Name::from_ascii(name)?, RecordType::A));
            let packet = message.to_vec()?;
            tokio::runtime::Runtime::new()?.block_on(async {
                let response = tokio::time::timeout(
                    Duration::from_secs(12),
                    dns_transport::exchange(
                        &packet,
                        proxy.is_some(),
                        &upstream,
                        proxy.unwrap_or(0),
                    ),
                )
                .await??;
                let response = Message::from_vec(&response)?;
                println!(
                    "DNS transport: {:?}, {} answers",
                    response.response_code(),
                    response.answers().len()
                );
                if response.id() != 12345 || response.answers().is_empty() {
                    return Err("invalid DNS transport response".into());
                }
                Ok(())
            })
        })(),
        "node-import" => subscription::import(),
        "dns-query" => (|| -> Result<()> {
            use hickory_proto::{
                op::{Message, Query},
                rr::{Name, RecordType},
            };
            let domain = env::args().nth(2).ok_or("domain required")?;
            let mut message = Message::new();
            message
                .set_id(12345)
                .set_recursion_desired(true)
                .add_query(Query::query(Name::from_ascii(domain)?, RecordType::A));
            let packet = message.to_vec()?;
            let port = number("main.dns_port", 1053)?;
            tokio::runtime::Runtime::new()?.block_on(async {
                let response = tokio::time::timeout(
                    Duration::from_secs(8),
                    dns::exchange(&packet, false, ([127, 0, 0, 1], port).into(), 0),
                )
                .await??;
                let response = Message::from_vec(&response)?;
                println!(
                    "DNS response: {:?}, {} answers",
                    response.response_code(),
                    response.answers().len()
                );
                if response.response_code() != hickory_proto::op::ResponseCode::NoError
                    || response.answers().is_empty()
                {
                    return Err("DNS query failed".into());
                }
                Ok(())
            })
        })(),
        "diagnostics" => {
            println!("{}", system::diagnostics());
            Ok(())
        }
        "connections" => system::connections().map(|v| println!("{v}")),
        "logs" => system::logs().map(|v| println!("{v}")),
        "geodata" => geodata::inspect().and_then(|v| {
            println!("{}", serde_json::to_string(&v)?);
            Ok(())
        }),
        "ebpf-verify" => env::args().nth(2).ok_or_else(|| "missing eBPF object path".into())
            .and_then(|path| ebpf::verify(&path)),
        "subscription-update" => tokio::runtime::Runtime::new()
            .map_err(Into::into)
            .and_then(|runtime| runtime.block_on(subscription::update_selected(&std::env::args().nth(2).unwrap_or_default())))
            .inspect(|_| system::event("subscription_updated"))
            .inspect_err(|error| system::event_detail("subscription_update_failed", &error.to_string())),
        "dns-cache-status" => dns::cache_command(false),
        "dns-cache-clear" => dns::cache_command(true),
        "statistics" => fs::read(format!("{RUN}/statistics.json"))
            .map_err(Into::into)
            .and_then(|bytes| {
                io::stdout().write_all(&bytes)?;
                Ok(())
            }),
        "check" => check_config()
            .map(|_| println!("Configuration valid"))
            .inspect_err(|error| system::event_detail("configuration_check_failed", &error.to_string())),
        "generate" => scheduled_node().and_then(|node| config(node.as_deref())).and_then(|v| {
            io::stdout().write_all(&serde_json::to_vec_pretty(&v)?)?;
            Ok(())
        }),
        "version" | "--version" => {
            println!("xray-router {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            println!("Usage: xray-router run|check|generate|version");
            Ok(())
        }
    };
    if let Err(e) = result {
        eprintln!("xray-router: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn manual_switch_accepts_only_selection_changes() {
        let previous = "xray-router.main=settings\nxray-router.main.node='old'\nxray-router.main.socks_port='10808'\n";
        let next = "xray-router.main=settings\nxray-router.main.socks_port='10808'\nxray-router.main.group='new'\nxray-router.main.manual_node_minute='20263401530'\n";
        assert_eq!(super::without_node_selection(previous), super::without_node_selection(next));
        assert_ne!(super::without_node_selection(previous),
            super::without_node_selection(&next.replace("10808", "10809")));
    }

    #[test]
    fn atomic_replaces_and_restricts_permissions() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let path = format!("/tmp/xray-router-test-{}", std::process::id());
        super::atomic(&path, b"first").unwrap();
        super::atomic(&path, b"second").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(path).unwrap();
    }
}
