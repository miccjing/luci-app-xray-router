use crate::Result;
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket, UnixListener},
    sync::Semaphore,
};
use tokio_socks::tcp::Socks5Stream;
type Flights =
    Arc<tokio::sync::Mutex<std::collections::HashMap<Vec<u8>, Arc<tokio::sync::Mutex<()>>>>>;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

static PROXY_GENERATION: AtomicU64 = AtomicU64::new(0);

pub fn proxy_replaced() {
    crate::dns_transport::retire_proxy_clients();
    if let Some(mut paths) = PATHS.get().and_then(|m| m.lock().ok()) {
        for stats in paths.values_mut().filter(|s| s.exit != "direct" && s.exit != "dnsmasq") {
            stats.updated = None;
            stats.penalty = 0;
            stats.latency = 0;
        }
    }
    PROXY_GENERATION.fetch_add(1, Ordering::Release);
}

// In-flight answers for a retired exit cannot populate the new generation.
fn cache_key(packet: &[u8], path: usize, direct: bool) -> Vec<u8> {
    let mut key = crate::dns_cache::Cache::key(packet, path);
    if !direct {
        key.extend_from_slice(&PROXY_GENERATION.load(Ordering::Acquire).to_le_bytes());
    }
    key
}

pub static QUERIES: AtomicU64 = AtomicU64::new(0);
pub static FAILURES: AtomicU64 = AtomicU64::new(0);
pub static CACHE_HITS: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct PathCounters {
    upstream: String,
    exit: String,
    requests: u64,
    failures: u64,
    timeouts: u64,
    invalid_responses: u64,
    upstream_errors: u64,
    last_response_code: Option<String>,
    last_ms: u64,
    latency: u64,
    penalty: u64,
    updated: Option<Instant>,
    rejected: u64,
    slow: u64,
}

static PATHS: OnceLock<Mutex<std::collections::BTreeMap<(usize, bool), PathCounters>>> = OnceLock::new();

pub fn path_statistics() -> serde_json::Value {
    PATHS.get().and_then(|paths| paths.lock().ok())
        .map(|paths| serde_json::Value::Array(paths.iter().map(|((path, backup), stats)| serde_json::json!({
            "backup": backup, "rejected":stats.rejected, "slow":stats.slow, "rule": path.checked_sub(3).map(|index| index + 1),
            "upstream":stats.upstream, "exit":stats.exit, "requests":stats.requests,
            "failures":stats.failures, "timeouts":stats.timeouts,
            "invalid_responses":stats.invalid_responses, "upstream_errors":stats.upstream_errors,
            "last_response_code":stats.last_response_code, "last_ms":stats.last_ms
        })).collect()))
        .unwrap_or_else(|| serde_json::json!([]))
}

struct LocalDns {
    domain: String,
    upstream: crate::dns_transport::Upstream,
}
fn system_upstream() -> Result<crate::dns_transport::Upstream> {
    let port = crate::command("uci", &["-q", "get", "dhcp.@dnsmasq[0].port"])
        .unwrap_or_default();
    let port = if port.trim().is_empty() { 53 } else { port.trim().parse()? };
    if port == 0 || port == crate::number("main.dns_port", 1053)? {
        return Err("local dnsmasq is disabled or would cause a DNS loop".into());
    }
    Ok(SocketAddr::from(([127, 0, 0, 1], port)).into())
}

impl LocalDns {
    fn configured() -> Option<Self> {
        let read = |field: &str| crate::command("uci", &["-q", "get", field])
            .unwrap_or_default().trim().to_owned();
        let domain = read("dhcp.@dnsmasq[0].domain").trim_matches('.').to_ascii_lowercase();
        if domain.is_empty() { return None; }
        Some(Self {domain, upstream:system_upstream().ok()?})
    }

    fn matches(&self, name: &str) -> bool {
        name == self.domain || name.strip_suffix(self.domain.as_str()).is_some_and(|prefix| prefix.ends_with('.'))
    }
}

fn question(packet: &[u8]) -> Result<String> {
    if packet.len() < 17 || packet[2] & 0x80 != 0 || packet[4..6] != [0, 1] {
        return Err("expected a single DNS question".into());
    }
    let mut offset = 12;
    let mut labels = Vec::new();
    loop {
        let n = *packet.get(offset).ok_or("truncated question")? as usize;
        offset += 1;
        if n == 0 {
            break;
        }
        if n > 63 || offset + n > packet.len() || offset + n > 267 {
            return Err("invalid DNS name".into());
        }
        labels.push(std::str::from_utf8(&packet[offset..offset + n])?.to_ascii_lowercase());
        offset += n;
    }
    if offset + 4 > packet.len() {
        return Err("truncated question type".into());
    }
    Ok(labels.join("."))
}
pub(crate) async fn exchange(
    packet: &[u8],
    proxy: bool,
    upstream: SocketAddr,
    socks: u16,
) -> Result<Vec<u8>> {
    if proxy {
        let mut stream = Socks5Stream::connect(("127.0.0.1", socks), upstream).await?;
        stream.write_u16(packet.len() as u16).await?;
        stream.write_all(packet).await?;
        let size = stream.read_u16().await? as usize;
        let mut response = vec![0; size];
        stream.read_exact(&mut response).await?;
        Ok(response)
    } else {
        let socket = UdpSocket::bind(if upstream.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(upstream).await?;
        socket.send(packet).await?;
        let mut response = vec![0; 65535];
        let n = socket.recv(&mut response).await?;
        response.truncate(n);
        Ok(response)
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Mode { Smart, Failover, Parallel }

fn parse_server(address: &str, listen: u16) -> Result<crate::dns_transport::Upstream> {
    let normalized = if let Ok(ip) = address.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        format!("udp://{}", SocketAddr::new(ip, 53))
    } else if address.parse::<SocketAddr>().is_ok() {
        format!("udp://{address}")
    } else {
        address.to_owned()
    };
    let url = reqwest::Url::parse(&normalized)?;
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
    let ip = host.parse::<std::net::IpAddr>().ok();
    if url.port() == Some(0) || url.fragment().is_some() || (url.scheme() == "udp" && ip.is_none()) {
        return Err("invalid DNS upstream".into());
    }
    if (ip.is_some_and(|ip| ip.is_loopback() || ip.is_unspecified()) || host.trim_end_matches('.') == "localhost")
        && url.port_or_known_default().unwrap_or(53) == listen {
        return Err("DNS resolver loop".into());
    }
    normalized.parse()
}

struct Rule {
    local_slot: Option<bool>, // false = primary, true = backup
    backup: Option<crate::dns_transport::Upstream>,
    mode: Mode,
    exit: String,
    domains: Vec<crate::routing::DomainPattern>,
    upstream: crate::dns_transport::Upstream,
    direct: bool,
    blocked: bool,
    port: Option<u16>,
    preferred: Option<hickory_proto::rr::RecordType>,
}

fn rules() -> Result<Vec<Rule>> {
    let mut result = Vec::new();
    let ports = crate::dns_node_ports()?;
    for section in crate::sections("dns_rule") {
        let field = |key| crate::get(&format!("{section}.{key}"));
        let all = field("match_all") == "1";
        let domains = if all { Vec::new() } else { crate::routing::patterns(&field("domain"))? };
        if !all && domains.is_empty() { return Err(format!("{section}: missing DNS match").into()); }
        let path = field("path");
        let address = field("upstream");
        let local = address == "localhost" && path != "block";
        let listen = crate::number("main.dns_port", 1053)?;
        let upstream = if local { system_upstream()? } else if path == "block" {
            "127.0.0.1:1".parse()?
        } else { parse_server(&address, listen)? };
        let second = field("backup_upstream");
        let backup = if second.is_empty() || path == "block" { None } else {
            if local && second == "localhost" {
                return Err(format!("{section}: duplicate DNS upstream").into());
            }
            let other = if second == "localhost" { system_upstream()? } else { parse_server(&second, listen)? };
            if matches!((&upstream, &other), (crate::dns_transport::Upstream::Url(a), crate::dns_transport::Upstream::Url(b)) if a == b) {
                return Err(format!("{section}: duplicate DNS upstream").into());
            }
            Some(other)
        };
        let mode = match field("dns_mode").as_str() {
            "" | "smart" => Mode::Smart,
            "failover" => Mode::Failover,
            "parallel" => Mode::Parallel,
            _ => return Err("invalid DNS mode".into()),
        };
        let port = path.strip_prefix("node:").and_then(|id| ports.get(id)).copied();
        if port.is_none() && !["direct","block","proxy"].contains(&path.as_str()) { return Err("invalid DNS node".into()); }
        use hickory_proto::rr::RecordType;
        let preferred = match field("answer_preference").as_str() {
            "" | "default" => None,
            "a" => Some(RecordType::A),
            "aaaa" => Some(RecordType::AAAA),
            _ => return Err(format!("{section}: invalid DNS answer preference").into()),
        };
        let local_slot = if local { Some(false) } else if second == "localhost" && backup.is_some() {
            Some(true)
        } else { None };
        let direct = path == "direct" || (local && backup.is_none());
        result.push(Rule { domains, upstream, backup, mode, direct, local_slot,
            blocked: path == "block", port, preferred, exit: path });
    }
    Ok(result)
}
pub fn check_rules() -> Result<()> { rules().map(|_| ()) }

#[derive(Clone)]
struct Resolver {
    system: crate::dns_transport::Upstream,
    local: Option<Arc<LocalDns>>,
    socks: u16,
    rules: Arc<Vec<Rule>>,
    cache: Arc<crate::dns_cache::Cache>,
    flights: Flights,
}
// Use only recent samples for this rule. A healthy first answer cancels the hedge.
fn plan(path: usize, mode: Mode, direct: bool) -> (bool, Duration) {
    if mode == Mode::Parallel { return (false, Duration::ZERO); }
    if mode == Mode::Failover { return (false, QUERY_TIMEOUT); }
    let paths = PATHS.get().and_then(|m| m.lock().ok());
    let sample = |backup| paths.as_ref().and_then(|p| p.get(&(path, backup)))
        .filter(|s| s.updated.is_some_and(|time| time.elapsed() < Duration::from_secs(60)))
        .map(|s| (s.latency, s.penalty)).unwrap_or((0, 0));
    let a = sample(false);
    let b = sample(true);
    let reverse = a.0 + a.1 > b.0 + b.1 + 50 && (b.0 > 0 || a.1 > 0);
    let latency = if reverse { b.0 } else { a.0 };
    // Keep the cold-start budget: a TLS handshake may take several RTTs.
    let delay = if direct && latency > 0 {
        (latency * 2 + 100).clamp(150, 800)
    } else {
        (latency * 2 + 100).clamp(300, 800)
    };
    (reverse, Duration::from_millis(delay))
}

impl Resolver {
    fn protect(response: &hickory_proto::op::Message, direct: bool) -> Result<()> {
        if !direct {
            for record in response.answers() {
                match record.data() {
                    Some(hickory_proto::rr::RData::A(ip)) => crate::dns_maps::publish(std::net::IpAddr::V4(ip.0), record.ttl())?,
                    Some(hickory_proto::rr::RData::AAAA(ip)) => crate::dns_maps::publish(std::net::IpAddr::V6(ip.0), record.ttl())?,
                    _ => {}
                }
            }
        }
        Ok(())
    }
    async fn resolve(&self, packet: &[u8]) -> Result<Vec<u8>> {
        self.resolve_query(packet, true).await
    }
    async fn resolve_query(&self, packet: &[u8], apply_preference: bool) -> Result<Vec<u8>> {
        let name = question(packet)?;
        let local = self.local.as_ref().filter(|local| local.matches(&name));
        let matched = if local.is_some() { None } else {
            self.rules.iter().enumerate().find(|(_, r)| r.domains.is_empty() || r.domains.iter().any(|p| p.matches(&name)))
        };
        if matched.is_some_and(|(_, r)| r.blocked) {
            let mut reply = hickory_proto::op::Message::from_vec(packet)?;
            reply.set_message_type(hickory_proto::op::MessageType::Response)
                .set_response_code(hickory_proto::op::ResponseCode::Refused);
            return Ok(reply.to_vec()?);
        }
        // Each immutable resolver path couples a concrete upstream and outbound.
        let (path, direct, upstream, socks, exit) = match (local, matched) {
            (Some(local), _) => (0, true, &local.upstream, self.socks, "dnsmasq"),
            (_, Some((index, r))) => (index + 3, r.direct, &r.upstream, r.port.unwrap_or(self.socks), r.exit.as_str()),
            _ => (0, true, &self.system, self.socks, "dnsmasq"),
        };
        let request = hickory_proto::op::Message::from_vec(packet)?;
        if request.op_code() != hickory_proto::op::OpCode::Query {
            return Err("only DNS queries are supported".into());
        }
        use hickory_proto::{op::{Message, MessageType, ResponseCode}, rr::RecordType};
        if apply_preference {
            let requested = request.queries()[0].query_type();
            if let Some(preferred) = matched.and_then(|(_, rule)| rule.preferred)
                .filter(|kind| matches!(requested, RecordType::A | RecordType::AAAA) && requested != *kind)
            {
                let mut probe = request.clone();
                probe.queries_mut()[0].set_query_type(preferred);
                let probe = probe.to_vec()?;
                let preferred_reply = Box::pin(self.resolve_query(&probe, false)).await;
                if preferred_reply.ok().and_then(|reply| Message::from_vec(&reply).ok())
                    .is_some_and(|reply| !reply.truncated() && reply.response_code() == ResponseCode::NoError
                        && reply.answers().iter().any(|record| record.record_type() == preferred))
                {
                    let mut reply = request;
                    reply.set_message_type(MessageType::Response)
                        .set_response_code(ResponseCode::NoError)
                        .set_authentic_data(false)
                        .set_recursion_available(true);
                    return Ok(reply.to_vec()?);
                }
            }
        }
        let key = cache_key(packet, path, direct);
        if let Some(mut response) = self.cache.get(&key, request.id()) {
            *response.queries_mut() = request.queries().to_vec();
            Self::protect(&response, direct)?;
            if apply_preference {
                CACHE_HITS.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(response.to_vec()?);
        }
        let gate = {
            let mut flights = self.flights.lock().await;
            if flights.len() >= 128 {
                if let Some(old) = flights
                    .iter()
                    .find(|(_, lock)| Arc::strong_count(lock) == 1)
                    .map(|(key, _)| key.clone())
                {
                    flights.remove(&old);
                }
            }
            if flights.len() >= 128 && !flights.contains_key(&key) {
                return Err("DNS in-flight limit reached".into());
            }
            Arc::clone(
                flights
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        let deadline = tokio::time::Instant::now() + QUERY_TIMEOUT;
        let _guard = tokio::time::timeout_at(deadline, gate.lock()).await?;
        if let Some(mut response) = self.cache.get(&key, request.id()) {
            *response.queries_mut() = request.queries().to_vec();
            Self::protect(&response, direct)?;
            if apply_preference {
                CACHE_HITS.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(response.to_vec()?);
        }
        let backup = matched.and_then(|(_, rule)| rule.backup.as_ref().map(|server| (server, rule.mode)));
        let dual = backup.is_some();
        let attempt = |upstream, secondary, deadline| {
            let request = &request;
            let via_local = matched.is_some_and(|(_, r)| r.local_slot == Some(secondary));
            let exit = if via_local { "dnsmasq" } else { exit };
            async move {
                let started = Instant::now();
                let exchange = tokio::time::timeout_at(
                    deadline,
                    crate::dns_transport::exchange(packet, !direct && !via_local, upstream, socks),
                ).await;
                let (result, failure) = match exchange {
                    Err(_) => (Err("DNS upstream timed out".into()), Some("timeout")),
                    Ok(Err(error)) => (Err(error), Some("upstream")),
                    Ok(Ok(response)) => {
                        let validated = hickory_proto::op::Message::from_vec(&response).ok().filter(|message| {
                            response.get(2).is_some_and(|flags| flags & 0x80 != 0)
                                && message.id() == request.id() && message.queries() == request.queries()
                        });
                        match validated {
                            Some(message) if dual && (message.truncated() || !matches!(message.response_code(),
                                hickory_proto::op::ResponseCode::NoError | hickory_proto::op::ResponseCode::NXDomain)) =>
                                (Err("DNS upstream returned unusable response".into()), Some("rejected")),
                            Some(message) => (Ok((response, message)), None),
                            None => (Err("invalid DNS upstream response".into()), Some("invalid")),
                        }
                    }
                };
                if let Ok(mut paths) = PATHS.get_or_init(|| Mutex::new(Default::default())).lock() {
                    let stats = paths.entry((path, secondary)).or_insert_with(|| PathCounters {
                        upstream:upstream.endpoint(), exit:exit.to_owned(), ..Default::default()
                    });
                    stats.requests += 1;
                    stats.last_ms = started.elapsed().as_millis() as u64;
                    stats.last_response_code = result.as_ref().ok().map(|(_, message)| format!("{:?}", message.response_code()));
                    stats.updated = Some(Instant::now());
                    stats.penalty = (stats.penalty * 3 + if failure.is_some() { 2400 } else { 0 }) / 4;
                    if failure.is_none() {
                        stats.latency = if stats.latency == 0 { stats.last_ms } else { (stats.latency * 3 + stats.last_ms) / 4 };
                    }
                    match failure {
                        Some("rejected") => { stats.rejected += 1; stats.failures += 1; }
                        Some("timeout") => { stats.timeouts += 1; stats.failures += 1; }
                        Some("invalid") => { stats.invalid_responses += 1; stats.failures += 1; }
                        Some(_) => { stats.upstream_errors += 1; stats.failures += 1; }
                        None => {}
                    }
                }
                result.map_err(|error: Box<dyn std::error::Error>| error.to_string())
            }
        };
        let result = if let Some((other, mode)) = backup {
            let (reverse, delay) = plan(path, mode, direct);
            let (first, second) = if reverse { (other, upstream) } else { (upstream, other) };
            let now = tokio::time::Instant::now();
            let first_deadline = if mode == Mode::Failover { now + (deadline - now) / 2 } else { deadline };
            let primary = attempt(first, reverse, first_deadline);
            let alternate = attempt(second, !reverse, deadline);
            tokio::pin!(primary, alternate);
            tokio::select! {
                biased;
                answer = &mut primary, if mode != Mode::Parallel => match answer {
                    Ok(reply) => Ok(reply),
                    Err(_) => alternate.await,
                },
                _ = tokio::time::sleep(delay) => {
                    tokio::select! {
                        answer = &mut primary => match answer {
                            Ok(reply) => Ok(reply),
                            Err(_) => alternate.await,
                        },
                        answer = &mut alternate => match answer {
                            Ok(reply) => {
                                if mode == Mode::Smart {
                                    if let Some(mut paths) = PATHS.get().and_then(|m| m.lock().ok()) {
                                        let stats = paths.entry((path, reverse)).or_insert_with(|| PathCounters {
                                            upstream:first.endpoint(), exit:exit.to_owned(), ..Default::default()
                                        });
                                        stats.slow += 1;
                                        stats.penalty = (stats.penalty + 300).min(2400);
                                        stats.updated = Some(Instant::now());
                                    }
                                }
                                Ok(reply)
                            },
                            Err(_) => primary.await,
                        },
                    }
                }
            }
        } else { attempt(upstream, false, deadline).await };
        let (response, message) = result?;
        Self::protect(&message, direct)?;
        self.cache.insert(key, message);
        Ok(response)
    }
}
fn servfail(packet: &[u8]) -> Vec<u8> {
    use hickory_proto::op::{Message, MessageType, ResponseCode};

    let Ok(request) = Message::from_vec(packet) else {
        return Vec::new();
    };
    let mut response = Message::error_msg(request.id(), request.op_code(), ResponseCode::ServFail);
    response.set_message_type(MessageType::Response)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true)
        .add_queries(request.queries().iter().cloned());
    response.to_vec().unwrap_or_default()
}

fn udp_response(request: &[u8], response: Vec<u8>) -> Vec<u8> {
    use hickory_proto::op::Message;

    // Keep responses within the IPv6 minimum MTU even when clients advertise more.
    let limit = Message::from_vec(request).map_or(512, |request| request.max_payload()).min(1232);
    if response.len() <= usize::from(limit) {
        return response;
    }

    let Ok(full) = Message::from_vec(&response) else {
        return servfail(request);
    };
    let mut truncated = Message::new();
    truncated.set_header(*full.header())
        .set_truncated(true)
        .set_authentic_data(false)
        .add_queries(full.queries().iter().cloned());
    if let Some(edns) = full.extensions() {
        truncated.set_edns(edns.clone());
    }
    if let Ok(wire) = truncated.to_vec() {
        if wire.len() <= usize::from(limit) {
            return wire;
        }
    }
    *truncated.extensions_mut() = None;
    if let Ok(wire) = truncated.to_vec() {
        if wire.len() <= usize::from(limit) {
            return wire;
        }
    }
    truncated.take_queries();
    truncated.to_vec().unwrap_or_default()
}
const CACHE_SOCKET: &str = "/var/run/xray-router/dns-cache.sock";

pub fn cache_command(clear: bool) -> Result<()> {
    use std::io::{Read, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(CACHE_SOCKET)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(&[u8::from(clear)])?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let result: serde_json::Value = serde_json::from_str(&response)?;
    println!("{result}");
    Ok(())
}

pub fn cache_capacity() -> Result<usize> {
    let raw = crate::get("main.dns_cache_capacity");
    if raw.is_empty() {
        return Ok(512);
    }
    match raw.parse::<usize>() {
        Ok(capacity @ 0..=8192) => Ok(capacity),
        _ => Err("DNS cache capacity must be between 0 and 8192".into()),
    }
}

pub async fn serve(ready: tokio::sync::oneshot::Sender<()>) -> Result<()> {
    let port = crate::number("main.dns_port", 1053)?;
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let resolver = Resolver {
        system: system_upstream()?,
        local: LocalDns::configured().map(Arc::new),
        socks: crate::dns_proxy_port()?,
        rules: Arc::new(rules()?),
        cache: Arc::new(crate::dns_cache::Cache::new(cache_capacity()?)),
        flights: Arc::default(),
    };
    let address = if crate::get("main.ebpf_enabled") == "1" {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port))
    } else {
        address
    };
    let udp = Arc::new(UdpSocket::bind(address).await?);
    let tcp = TcpListener::bind(address).await?;
    let _ = std::fs::remove_file(CACHE_SOCKET);
    let control = UnixListener::bind(CACHE_SOCKET)?;
    let _ = ready.send(());
    let permits = Arc::new(Semaphore::new(128));
    loop {
        let mut packet = vec![0; 4096];
        tokio::select! {
            request = control.accept() => {
                let (mut stream, _) = request?;
                if let Ok(permit) = Arc::clone(&permits).try_acquire_owned() {
                    let cache = Arc::clone(&resolver.cache);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = tokio::time::timeout(Duration::from_secs(1), async {
                            let command = stream.read_u8().await?;
                            if command <= 1 {
                                stream.write_all(cache.status(command == 1).to_string().as_bytes()).await?;
                            }
                            Ok::<_, std::io::Error>(())
                        }).await;
                    });
                }
            }
            received = udp.recv_from(&mut packet) => {
                let (n, peer) = received?;
                packet.truncate(n);
                QUERIES.fetch_add(1, Ordering::Relaxed);
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    FAILURES.fetch_add(1, Ordering::Relaxed);
                    let _ = udp.send_to(&udp_response(&packet, servfail(&packet)), peer).await;
                    continue;
                };
                let socket = Arc::clone(&udp);
                let r = resolver.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let response = r.resolve(&packet).await.unwrap_or_else(|_| {
                        FAILURES.fetch_add(1, Ordering::Relaxed); servfail(&packet)
                    });
                    let _ = socket.send_to(&udp_response(&packet, response), peer).await;
                });
            }
            accepted = tcp.accept() => {
                let (stream, _) = accepted?;
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else { continue; };
                let r = resolver.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tcp_query(stream, r).await;
                });
            }
        }
    }
}
async fn tcp_query(mut stream: TcpStream, resolver: Resolver) -> Result<()> {
    loop {
        // A DNS client can send more than one question on the same TCP connection.
        let mut packet = match tokio::time::timeout(Duration::from_secs(5), async {
            let size = stream.read_u16().await? as usize;
            if !(12..=4096).contains(&size) {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid DNS request size"));
            }
            let mut packet = vec![0; size];
            stream.read_exact(&mut packet).await?;
            Ok::<_, std::io::Error>(packet)
        }).await {
            Ok(Ok(packet)) => packet,
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => return Ok(()),
        };
        QUERIES.fetch_add(1, Ordering::Relaxed);
        packet = resolver.resolve(&packet).await.unwrap_or_else(|_| {
            FAILURES.fetch_add(1, Ordering::Relaxed);
            servfail(&packet)
        });
        tokio::time::timeout(QUERY_TIMEOUT, async {
            stream.write_u16(packet.len() as u16).await?;
            stream.write_all(&packet).await
        }).await??;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn udp_response_truncates_to_client_limit() {
        use hickory_proto::{op::{Edns, Message, MessageType}, rr::{rdata::TXT, RData, Record}};

        let request = Message::from_vec(&query()).unwrap();
        let mut response = request.clone();
        response.set_message_type(MessageType::Response);
        for _ in 0..4 {
            response.add_answer(Record::from_rdata(
                request.queries()[0].name().clone(), 60, RData::TXT(TXT::new(vec!["x".repeat(220)])),
            ));
        }
        let wire = response.to_vec().unwrap();
        assert!(wire.len() > 512 && wire.len() < 1232);
        let shortened = udp_response(&query(), wire.clone());
        assert!(shortened.len() <= 512);
        let shortened = Message::from_vec(&shortened).unwrap();
        assert!(shortened.truncated());
        assert_eq!(shortened.id(), request.id());
        assert_eq!(shortened.queries(), request.queries());

        let mut edns_request = request;
        edns_request.set_edns(Edns::new().set_max_payload(1232).clone());
        assert_eq!(udp_response(&edns_request.to_vec().unwrap(), wire.clone()), wire);
    }

    #[test]
    fn servfail_encodes_a_consistent_response_to_edns_query() {
        use hickory_proto::op::{Edns, Message, MessageType, ResponseCode};

        let mut request = Message::from_vec(&query()).unwrap();
        request.set_edns(Edns::new());
        let wire = servfail(&request.to_vec().unwrap());
        let response = Message::from_vec(&wire).unwrap();
        assert_eq!(response.id(), request.id());
        assert_eq!(response.message_type(), MessageType::Response);
        assert_eq!(response.response_code(), ResponseCode::ServFail);
        assert_eq!(response.queries(), request.queries());
        assert_eq!(response.to_vec().unwrap(), wire);
    }

    #[tokio::test]
    async fn local_uses_dnsmasq_in_either_slot_with_unavailable_proxy() {
        use hickory_proto::op::{Message, MessageType};
        for secondary in [false, true] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let local = || socket.local_addr().unwrap().into();
            let remote = || "192.0.2.1:53".parse().unwrap();
            let resolver = Resolver {
                system: local(), local: None, socks: 0,
                rules: Arc::new(vec![Rule {
                    local_slot: Some(secondary), domains: vec![],
                    upstream: if secondary { remote() } else { local() },
                    backup: Some(if secondary { local() } else { remote() }),
                    mode: Mode::Failover, direct: false, blocked: false,
                    port: None, preferred: None, exit: "proxy".into(),
                }]),
                cache: Arc::new(crate::dns_cache::Cache::new(8)), flights: Arc::default(),
            };
            let task = tokio::spawn(async move {
                let mut buf = [0; 512];
                let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
                let mut reply = Message::from_vec(&buf[..len]).unwrap();
                reply.set_message_type(MessageType::Response);
                socket.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            });
            resolver.resolve(&query()).await.unwrap();
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn dual_dns_paths() {
        use hickory_proto::op::{Message, MessageType, ResponseCode};
        for (mode, code, expect_backup) in [
            (Mode::Smart, None, true),
            (Mode::Failover, Some(ResponseCode::ServFail), true),
            (Mode::Parallel, Some(ResponseCode::Refused), true),
            (Mode::Failover, Some(ResponseCode::NXDomain), false),
            (Mode::Failover, Some(ResponseCode::NoError), false),
        ] {
            let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let r = Resolver {
                system: primary.local_addr().unwrap().into(),
                local: None, socks: 0,
                rules: Arc::new(vec![Rule {
                    local_slot: None,
                    domains: vec![], upstream: primary.local_addr().unwrap().into(),
                    backup: Some(backup.local_addr().unwrap().into()), mode,
                    direct: true, blocked: false, port: None, preferred: None, exit: "direct".into(),
                }]),
                cache: Arc::new(crate::dns_cache::Cache::new(8)), flights: Arc::default(),
            };
            let serve = |socket: UdpSocket, code| tokio::spawn(async move {
                let mut buf = [0; 512];
                let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
                let mut reply = Message::from_vec(&buf[..len]).unwrap();
                reply.set_message_type(MessageType::Response).set_response_code(code);
                socket.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            });
            let _first = if let Some(value) = code { Some(serve(primary, value)) } else { None };
            let other = serve(backup, ResponseCode::NoError);
            let answer = tokio::time::timeout(Duration::from_secs(2), r.resolve(&query())).await.unwrap().unwrap();
            assert_eq!(Message::from_vec(&answer).unwrap().response_code(),
                if expect_backup { ResponseCode::NoError } else { code.unwrap() });
            assert_eq!(tokio::time::timeout(Duration::from_millis(50), other).await.is_ok(), expect_backup);
        }
    }

    #[test]
    fn switch_invalidates_only_proxy_keys() {
        let direct = cache_key(&query(), 3, true);
        let proxy = cache_key(&query(), 4, false);
        proxy_replaced();
        assert_eq!(direct, cache_key(&query(), 3, true));
        assert_ne!(proxy, cache_key(&query(), 4, false));
    }

    #[test]
    fn adaptive_delay_keeps_cold_and_proxy_budget() {
        let path = 999;
        assert_eq!(plan(path, Mode::Smart, true).1.as_millis(), 300);
        PATHS.get_or_init(Default::default).lock().unwrap().insert((path, false), PathCounters {
            latency: 26, updated: Some(Instant::now()), exit: "direct".into(), ..Default::default()
        });
        assert_eq!(plan(path, Mode::Smart, true).1.as_millis(), 152);
        assert_eq!(plan(path, Mode::Smart, false).1.as_millis(), 300);
    }

    fn query() -> Vec<u8> {
        vec![
            0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
        ]
    }
    #[test]
    fn local_dns_matches_domain_at_label_boundary() {
        let local = super::LocalDns { domain:"lan".into(), upstream:"127.0.0.1:53".parse().unwrap() };
        assert!(local.matches("printer.lan"));
        assert!(local.matches("lan"));
        assert!(!local.matches("vlan"));
        assert!(!local.matches("lan.example"));
    }

    #[tokio::test]
    async fn truncated_udp_retries_tcp_at_same_upstream() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(address).await.unwrap();
        let server = tokio::spawn(async move {
            let mut request = [0; 512];
            let (size, peer) = udp.recv_from(&mut request).await.unwrap();
            request[2] |= 0x82;
            udp.send_to(&request[..size], peer).await.unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            let length = stream.read_u16().await.unwrap();
            let mut response = vec![0; length as usize];
            stream.read_exact(&mut response).await.unwrap();
            response[2] |= 0x80;
            stream.write_u16(length).await.unwrap();
            stream.write_all(&response).await.unwrap();
        });
        let result = tokio::time::timeout(Duration::from_secs(2),
            crate::dns_transport::exchange(&query(), false, &address.into(), 0)).await.unwrap().unwrap();
        assert_eq!(result[2] & 0x82, 0x80);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn direct_dns_uses_udp() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut packet = [0; 512];
            let (n, peer) = upstream.recv_from(&mut packet).await.unwrap();
            packet[2] |= 0x80;
            upstream.send_to(&packet[..n], peer).await.unwrap();
        });
        let result = exchange(&query(), false, address, 1).await.unwrap();
        assert_eq!(result[2] & 0x80, 0x80);
        task.await.unwrap();
    }
    #[tokio::test]
    async fn proxy_dns_uses_socks_tcp() {
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = socks.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut stream, _) = socks.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[5, 1, 0, 1]);
            assert_eq!(&request[4..8], &[1, 1, 1, 1]);
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                .await
                .unwrap();
            let size = stream.read_u16().await.unwrap();
            let mut packet = vec![0; size as usize];
            stream.read_exact(&mut packet).await.unwrap();
            packet[2] |= 0x80;
            stream.write_u16(size).await.unwrap();
            stream.write_all(&packet).await.unwrap();
        });
        let result = exchange(&query(), true, "1.1.1.1:53".parse().unwrap(), port)
            .await
            .unwrap();
        assert_eq!(&result[..2], &[0x12, 0x34]);
        task.await.unwrap();
    }
    #[tokio::test]
    async fn failed_proxy_never_uses_direct_dns() {
        let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let unavailable = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = unavailable.local_addr().unwrap().port();
        drop(unavailable);
        let resolver = Resolver {
            system: direct.local_addr().unwrap().into(),
            local: None,
            socks: port,
            rules: Arc::new(vec![Rule {
                local_slot: None,
                domains: vec![], backup: Some(direct.local_addr().unwrap().into()), mode: Mode::Smart,
                upstream: "1.1.1.1:53".parse().unwrap(),
                direct: false,
                blocked: false,
                port: None,
                preferred: None,
                exit: "proxy".into(),
            }]),
            cache: Arc::new(crate::dns_cache::Cache::new(8)),
            flights: Arc::default(),
        };
        assert!(resolver.resolve(&query()).await.is_err());
        let mut aaaa = hickory_proto::op::Message::from_vec(&query()).unwrap();
        aaaa.queries_mut()[0].set_query_type(hickory_proto::rr::RecordType::AAAA);
        assert!(resolver.resolve(&aaaa.to_vec().unwrap()).await.is_err());
        assert!(resolver.resolve(&query()).await.is_err());
        let mut buffer = [0; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), direct.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }
    #[test]
    fn rejects_compressed_and_truncated_questions() {
        assert!(super::question(&[0; 12]).is_err());
        let mut p = vec![0; 18];
        p[5] = 1;
        p[12] = 0xc0;
        assert!(super::question(&p).is_err());
        p[12] = 1;
        p[13] = b'a';
        p[14] = 0;
        assert!(super::question(&p).is_err());
        p.push(1);
        assert_eq!(super::question(&p).unwrap(), "a");
    }
}
