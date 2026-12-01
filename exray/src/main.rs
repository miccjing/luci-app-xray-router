mod dns_maps;
mod socket_policy;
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
mod rust_tun;
mod ip_direct;
mod xray_api;
use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const RUN: &str = "/var/run/exray";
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
fn rust_backend() -> bool {
    get("main.ebpf_enabled") == "1" && get("main.transparent_backend") == "xray-rust"
}
pub(crate) fn socket_backend() -> bool {
    get("main.ebpf_enabled") == "1" && get("main.transparent_backend") == "socket"
}
fn tun_mtu() -> Result<u16> {
    let mtu = number("main.mtu", 1500)?;
    if !(1280..=9000).contains(&mtu) {
        return Err("TUN MTU must be 1280 through 9000".into());
    }
    Ok(mtu)
}
fn service_core_command() -> Command {
    if rust_backend() {
        let mut command = Command::new("/usr/bin/xray-rust");
        command.current_dir("/usr/share/v2ray");
        command
    } else {
        xray_command()
    }
}
fn xray_command() -> Command {
    let mut command = Command::new("/usr/bin/xray");
    if env::var_os("XRAY_LOCATION_ASSET").is_none() {
        command.env("XRAY_LOCATION_ASSET", "/usr/share/v2ray");
    }
    command
}

fn spawn_core(path: &str) -> Result<ManagedChild> {
    use std::os::unix::process::CommandExt;
    let parent = unsafe { libc::getpid() };
    use std::os::fd::AsRawFd;
    let tun = if rust_backend() { Some(rust_tun::open()?) } else { None };
    let tun_fd = tun.as_ref().map(AsRawFd::as_raw_fd);
    let mut core = service_core_command();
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

fn get(key: &str) -> String {
    let mut query = Command::new("uci");
    if let Ok(directory) = env::var("EXRAY_UCI_DIR") {
        query.args(["-c", &directory]);
    }
    query
        .args(["-q", "get", &format!("exray.{key}")])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| match key {
            "main.direct_dns" => "223.5.5.5:53".to_owned(),
            "main.proxy_dns" => "1.1.1.1:53".to_owned(),
            "main.lan_interface" => "br-lan".to_owned(),
            _ => String::new(),
        })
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
    command("uci", &["-q", "show", "exray"])
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(_, value)| *value == kind)
        .filter_map(|(name, _)| name.strip_prefix("exray.").map(str::to_owned))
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
        if !["subscription", "imported"].contains(&source)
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
        if source != "imported" && !subscription::has_runtime_snapshot(source) {
            return Err(subscription::MissingSnapshot(source.to_owned()).into());
        }
        return Err("selected subscription node is no longer present".into());
    }
    if node.is_empty() || !node.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        return Err("invalid proxy node name".into());
    }
    Ok(serde_json::from_str(&get(&format!("{node}.outbound")))?)
}

fn dns_active() -> bool {
    !sections("dns_rule").is_empty() || get("main.dns_enabled") == "1" || get("main.ebpf_enabled") == "1"
}
fn dns_proxy_port() -> Result<u16> {
    let used = [number("main.socks_port",10808)?, number("main.api_port",10809)?, number("main.dns_port",1053)?];
    Ok((10810..=10813).find(|p| !used.contains(p)).unwrap())
}
fn rule_exit(section: &str, kind: &str, key: &str) -> String {
    let value = get(&format!("{section}.{key}"));
    if value != "follow" { return value; }
    sections(kind).into_iter().rev()
        .find(|id| get(&format!("{id}.match_all")) == "1")
        .map(|id| get(&format!("{id}.{key}"))).unwrap_or_default()
}
fn dns_node_ports() -> Result<std::collections::BTreeMap<String,u16>> {
    let reserved = [number("main.socks_port",10808)?, number("main.api_port",10809)?, number("main.dns_port",1053)?, dns_proxy_port()?, 12345];
    let mut ports = (10814..=u16::MAX).filter(|p| !reserved.contains(p));
    let mut nodes = std::collections::BTreeMap::new();
    for section in sections("dns_rule") {
        let path = rule_exit(&section,"dns_rule","path");
        if let Some(id) = path.strip_prefix("node:") {
            if !nodes.contains_key(id) { nodes.insert(id.to_owned(), ports.next().ok_or("too many DNS nodes")?); }
        }
    }
    Ok(nodes)
}
fn route_node(routes: &mut std::collections::BTreeMap<String,Value>, id: &str) -> Result<Value> {
            if !routes.contains_key(id) {
                let mut target = node_outbound(id)?;
                if !target["settings"].is_object() || !node::supported(target["protocol"].as_str().unwrap_or(""))
                    || target.get("proxySettings").is_some() {
                    return Err("invalid route node".into());
                }
                bootstrap::outbound(&mut target)?;
                target["tag"] = json!(format!("route_node_{}", routes.len()));
                routes.insert(id.to_owned(), target);
            }
            Ok(routes[id]["tag"].clone())
}
fn scheduled_node() -> Result<Option<String>> {
    if get("main.node_schedule_enabled") != "1" {
        return Ok(None);
    }
    let now = command("date", &["+%H:%M"])?;
    let minute = |value: &str| -> Option<u16> {
        if value.len() != 5 { return None; }
        let (hour, minute) = value.split_once(':')?;
        let (hour, minute) = (hour.parse::<u16>().ok()?, minute.parse::<u16>().ok()?);
        (hour < 24 && minute < 60).then_some(hour * 60 + minute)
    };
    let now = minute(now.trim()).ok_or("invalid system time")?;
    let mut selected = None;
    let mut best = 1440;
    for section in sections("node_schedule") {
        let time = minute(&get(&format!("{section}.time"))).ok_or("invalid node schedule time")?;
        let age = (now + 1440 - time) % 1440;
        if age < best {
            let node = get(&format!("{section}.node"));
            if node.is_empty() { return Err("missing scheduled node".into()); }
            selected = Some(node);
            best = age;
        }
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
    let mut outbound = if !has_default {
        json!({"protocol":"freedom","settings":{}})
    } else {
        node_outbound(&node)?
    };
    let proto = outbound["protocol"]
        .as_str()
        .ok_or("node protocol is missing")?;
    if !node.is_empty() && !node::supported(proto) {
        return Err("unsupported node protocol".into());
    }
    if !outbound.is_object() || !outbound["settings"].is_object() {
        return Err("node settings must be an object".into());
    }
    if outbound.get("proxySettings").is_some() {
        return Err("chained proxy settings are not supported".into());
    }
    outbound["tag"] = json!("proxy");
    bootstrap::outbound(&mut outbound)?;
    let mut inbounds = Vec::new();
    if get("main.socks_enabled") == "1" {
        inbounds.push(json!({"tag":"socks","listen":"127.0.0.1",
            "port":number("main.socks_port", 10808)?,"protocol":"socks",
            "settings":{"auth":"noauth","udp":true}}));
    }
    if get("main.ebpf_enabled") == "1" {
        if socket_backend() {
            for (tag, listen) in [("transparent4", "0.0.0.0"), ("transparent6", "::")] {
                let v6only = tag == "transparent6";
                inbounds.push(json!({
                    "tag":tag, "listen":listen, "port":12345,
                    "protocol":"dokodemo-door",
                    "settings":{"network":"tcp,udp","followRedirect":true},
                    "streamSettings":{"sockopt":{"tproxy":"tproxy","v6only":v6only}},
                    "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}
                }));
            }
        } else {
            let mut inbound = json!({
                "tag":"tun", "protocol":"tun",
                "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}
            });
            if !rust_backend() {
                inbound["settings"] = json!({"name":"exray0","mtu":tun_mtu()?});
            }
            inbounds.push(inbound);
        }
    }
    if dns_active() {
        inbounds.push(json!({"tag":"dns-proxy","listen":"127.0.0.1","port":dns_proxy_port()?,
            "protocol":"socks","settings":{"auth":"noauth","udp":true}}));
    }
    let mut routes = std::collections::BTreeMap::new();
    let mut rules = vec![];
    for section in sections("rule") {
        let action = rule_exit(&section,"rule","action");
        let tag = if let Some(id) = action.strip_prefix("node:") {
            route_node(&mut routes, id)?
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
        let tag = route_node(&mut routes, &id)?;
        inbounds.push(json!({"tag":inbound,"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":true}}));
        rules.insert(0,json!({"type":"field","inboundTag":[inbound],"outboundTag":tag}));
    }
    let mut generated = json!({"log":{"loglevel":"warning"},"inbounds":inbounds,
        "outbounds":[outbound,{"tag":"direct","protocol":"freedom"},
            {"tag":"block","protocol":"blackhole"}],
        "routing":{"domainStrategy":"AsIs","rules":rules}});
    generated["outbounds"].as_array_mut().unwrap().extend(routes.into_values());
    let api_port = number("main.api_port", 10809)?;
    if api_port == number("main.socks_port", 10808)? || api_port == number("main.dns_port", 1053)? {
        return Err("API, DNS and SOCKS ports must be distinct".into());
    }
    if !rust_backend() {
        generated["api"] = json!({"tag":"api","services":["StatsService"]});
        generated["stats"] = json!({});
        generated["policy"] =
            json!({"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}});
        generated["inbounds"]
            .as_array_mut()
            .ok_or("invalid inbounds")?
            .push(json!({"tag":"api-in","listen":"127.0.0.1","port":api_port,
                "protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}));
        generated["routing"]["rules"]
            .as_array_mut()
            .ok_or("invalid rules")?
            .insert(
                0,
                json!({"type":"field","inboundTag":["api-in"],"outboundTag":"api"}),
            );
    }
    if !rust_backend() {
        generated["log"]["access"] = json!("none");
    }
    let level = get("main.loglevel");
    if !level.is_empty() {
        if !["debug", "info", "warning", "error", "none"].contains(&level.as_str()) {
            return Err("invalid log level".into());
        }
        generated["log"]["loglevel"] = json!(level);
    }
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
            let mut node = node_outbound(member)?;
            bootstrap::outbound(&mut node)?;
            let tag = format!("group_node_{index}");
            node["tag"] = json!(tag);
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
        generated["routing"]["rules"].as_array_mut().unwrap().insert(usize::from(!rust_backend()), forced);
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
    if get("main.ebpf_enabled") == "1" && !socket_backend() && !std::path::Path::new("/dev/net/tun").exists() {
        return Err("TUN device missing: install and load the matching kmod-tun package".into());
    }
    if dns_active() {
        dns::check_rules()?;
        if number("main.dns_port", 1053)? == number("main.socks_port", 10808)? {
            return Err("DNS and SOCKS ports must be distinct".into());
        }
    }
    fs::create_dir_all(RUN)?;
    fs::set_permissions(RUN, fs::Permissions::from_mode(0o700))?;
    let candidate = format!("{RUN}/candidate-{}.json", std::process::id());
    atomic(&candidate, &serde_json::to_vec_pretty(&config(scheduled)?)?)?;
    let mut validator = service_core_command();
    if rust_backend() {
        validator.args(["config", "check", "--config", &candidate]);
    } else {
        validator.args(["run", "-test", "-config", &candidate]);
    }
    let status = validator.stdout(Stdio::null()).status();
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
        let section = missing.0.strip_prefix("subscription_").unwrap_or("main");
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
fn wait_for_transparent_socket(child: &mut ManagedChild) -> Result<()> {
    if socket_backend() {
        wait_for_core(child, ([127, 0, 0, 1], 12345).into())?;
        wait_for_core(child, (std::net::Ipv6Addr::LOCALHOST, 12345).into())?;
    }
    Ok(())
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
    let mut child = spawn_core(path)?;
    wait_for_core(&mut child, listener)?;
    wait_for_transparent_socket(&mut child)?;
    let engine = attach_capture(path)?;
    Ok((child, engine))
}

fn active_state(scheduled: Option<&str>) -> Result<system::Ready> {
    let (node, group) = match scheduled {
        Some(node) => (node.to_owned(), String::new()),
        None => (get("main.node"), get("main.group")),
    };
    system::Ready::new(if group.is_empty() { &node } else { "" }, &group, scheduled.is_some())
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
        return Err("another exray instance is already running".into());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let mut recovery = recovery::Recovery::begin();
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(sig, Arc::clone(&stop))?;
    }
    let mut scheduled = scheduled_node()?;
    let path = prepare(true, scheduled.as_deref())?;
    let runtime = tokio::runtime::Runtime::new()?;
    let mut child = spawn_core(&path)?;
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
    let api_port = number("main.api_port", 10809)?;
    let ready_port = if rust_backend() { dns_proxy_port()? } else { api_port };
    let api = std::net::SocketAddr::from(([127, 0, 0, 1], ready_port));
    wait_for_core(&mut child, api)?;
    wait_for_transparent_socket(&mut child)?;
    let mut network = if get("main.ebpf_enabled") == "1" {
        Some(network::Network::install(&get("main.lan_interface"),
            number("main.dns_port", 1053)?, !socket_backend())?)
    } else { None };
    let _socket_routes = if socket_backend() {
        Some(socket_policy::SocketRoutes::install(&runtime)?)
    } else {
        None
    };
    let mut engine = attach_capture(&path)?;
    recovery.commit()?;
    let mut ready = Some(active_state(scheduled.as_deref())?);
    let mut next_schedule_check = std::time::Instant::now() + Duration::from_secs(15);
    let mut previous: Option<(std::time::Instant, u64, u64)> = None;
    system::event_detail("service_started", if rust_backend() {
        "TCX + xray-rust TUN"
    } else if socket_backend() {
        "TCX + Xray Socket"
    } else if engine.is_some() {
        "TCX + Xray TUN"
    } else {
        "Xray Core"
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
        if std::time::Instant::now() >= next_schedule_check {
            next_schedule_check = std::time::Instant::now() + Duration::from_secs(15);
            let next = scheduled_node().and_then(|next| {
                if next == scheduled {
                    return Ok(None);
                }
                Ok(Some((validated_candidate(next.as_deref())?, next)))
            });
            match next {
                Ok(Some((candidate, next))) => {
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
                            scheduled = next;
                            system::event("scheduled_node_switched");
                        }
                        Err(error) => {
                            let _ = fs::remove_file(&candidate);
                            system::event_detail("scheduled_node_switch_failed", &error.to_string());
                            (child, engine) = launch_replacement(&path, api)
                                .map_err(|error| format!("could not restore previous core after scheduled switch: {error}"))?;
                            next_schedule_check += Duration::from_secs(45);
                        }
                    }
                    previous = None;
                    ready = Some(active_state(scheduled.as_deref())?);
                }
                Ok(None) => {}
                Err(error) => {
                    system::event_detail("scheduled_node_switch_failed", &error.to_string());
                    next_schedule_check += Duration::from_secs(45);
                }
            }
        }
        if tick.is_multiple_of(20) {
            let mut stats = engine.as_ref().map(|engine| engine.stats()).transpose()
                .unwrap_or_else(|_| Some(json!({"statistics_error":true}))).unwrap_or_else(|| json!({}));
            if let Some(engine) = engine.as_ref() {
                let _ = atomic(&format!("{RUN}/connections.json"),
                    &serde_json::to_vec(&engine.connections().unwrap_or_else(|_| json!({"available":false,"connections":[]})))?);
            }
            stats["dns_paths"] = dns::path_statistics();
            stats["dns_queries"] = json!(dns::QUERIES.load(Ordering::Relaxed));
            stats["dns_failures"] = json!(dns::FAILURES.load(Ordering::Relaxed));
            stats["dns_cache_hits"] = json!(dns::CACHE_HITS.load(Ordering::Relaxed));
            if let Some(counters) = (!rust_backend()).then(|| runtime.block_on(xray_api::statistics(api_port)).ok()).flatten() {
                let mut upload = 0u64;
                let mut download = 0u64;
                if let Some(nodes) = counters.as_object() {
                    for (tag, node) in nodes {
                        if tag == "proxy" || tag.starts_with("group_node_") {
                            upload = upload.saturating_add(node["uplink"].as_u64().unwrap_or(0));
                            download =
                                download.saturating_add(node["downlink"].as_u64().unwrap_or(0));
                        }
                    }
                }
                let now = std::time::Instant::now();
                if let Some((time, up, down)) = previous {
                    let elapsed = now.duration_since(time).as_secs_f64().max(0.001);
                    stats["proxy_upload_bytes_per_second"] =
                        json!((upload.saturating_sub(up) as f64 / elapsed) as u64);
                    stats["proxy_download_bytes_per_second"] =
                        json!((download.saturating_sub(down) as f64 / elapsed) as u64);
                }
                previous = Some((now, upload, download));
                stats["proxy_upload_bytes"] = json!(upload);
                stats["proxy_download_bytes"] = json!(download);
                stats["xray_outbounds"] = counters;
            }
            let _ = atomic(
                &format!("{RUN}/statistics.json"),
                &serde_json::to_vec(&stats)?,
            );
        }
        tick += 1;
        thread::sleep(Duration::from_millis(250));
    }
    drop(ready);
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
            println!("exray {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            println!("Usage: exray run|check|generate|version");
            Ok(())
        }
    };
    if let Err(e) = result {
        eprintln!("exray: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn atomic_replaces_and_restricts_permissions() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let path = format!("/tmp/exray-test-{}", std::process::id());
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
