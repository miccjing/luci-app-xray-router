use crate::Result;
use serde_json::{json, Value};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    time::Duration,
};
pub fn resolve(host: &str) -> Result<IpAddr> {
    if crate::get("main.bootstrap_enabled") == "0" {
        use std::net::ToSocketAddrs;
        let ipv6 = crate::get("main.ipv6") == "1";
        return (host, 0).to_socket_addrs()?
            .find(|address| address.is_ipv4() || ipv6)
            .map(|address| address.ip())
            .ok_or_else(|| "system DNS returned no usable address".into());
    }

    use std::{
        collections::HashMap,
        sync::{Mutex, OnceLock},
        time::Instant,
    };
    type Entries = HashMap<String, (Instant, IpAddr)>;
    static CACHE: OnceLock<Mutex<Entries>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    static SERVER: OnceLock<String> = OnceLock::new();
    let key = format!(
        "{}:{host}",
        SERVER.get_or_init(|| crate::get("main.bootstrap_dns"))
    );
    if let Ok(entries) = cache.lock() {
        if let Some((time, ip)) = entries.get(&key) {
            if time.elapsed() < Duration::from_secs(30) {
                return Ok(*ip);
            }
        }
    }
    let ip = resolve_uncached(host)?;
    if let Ok(mut entries) = cache.lock() {
        if entries.len() >= 128 {
            entries.clear();
        }
        entries.insert(key, (Instant::now(), ip));
    }
    Ok(ip)
}
fn resolve_uncached(host: &str) -> Result<IpAddr> {
    use hickory_proto::{
        op::{Message, Query},
        rr::{Name, RData, RecordType},
    };
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(IpAddr::from([127, 0, 0, 1]));
    }
    let raw = crate::get("main.bootstrap_dns");
    let (tcp, addr) = if let Some(addr) = raw.strip_prefix("tcp://") { (true, addr) }
        else { (false, raw.strip_prefix("udp://").unwrap_or(&raw)) };
    let endpoint: SocketAddr = if addr.is_empty() { "223.5.5.5:53".parse()? }
        else if let Ok(ip) = addr.parse::<IpAddr>() { SocketAddr::new(ip,53) }
        else { addr.parse()? };
    if endpoint.ip().is_loopback() && crate::get("main.ebpf_enabled") == "1" {
        return Err("managed DNS requires a non-loopback bootstrap server".into());
    }
    let socket = UdpSocket::bind(if endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.connect(endpoint)?;
    let name = Name::from_ascii(host)?;
    for kind in [RecordType::A, RecordType::AAAA] {
        if kind == RecordType::AAAA && crate::get("main.ipv6") != "1" {
            continue;
        }
        let id = (std::process::id() as u16)
            ^ if kind == RecordType::A {
                0x8312
            } else {
                0xa312
            };
        let mut query = Message::new();
        query
            .set_id(id)
            .set_recursion_desired(true)
            .add_query(Query::query(name.clone(), kind));
        let packet = query.to_vec()?;
        let response = if tcp {
            use std::io::{Read,Write};
            let timeout = Duration::from_secs(3);
            let mut conn = std::net::TcpStream::connect_timeout(&endpoint,timeout)?;
            conn.set_read_timeout(Some(timeout))?;
            conn.set_write_timeout(Some(timeout))?;
            conn.write_all(&(packet.len() as u16).to_be_bytes())?;
            conn.write_all(&packet)?;
            let mut size = [0;2];
            conn.read_exact(&mut size)?;
            let mut bytes = vec![0;u16::from_be_bytes(size) as usize];
            conn.read_exact(&mut bytes)?;
            Message::from_vec(&bytes)?
        } else {
            socket.send(&packet)?;
            let mut bytes = [0;4096];
            let n = socket.recv(&mut bytes)?;
            Message::from_vec(&bytes[..n])?
        };
        if response.id() != id || response.queries() != query.queries() || response.truncated() {
            return Err("invalid bootstrap DNS response".into());
        }
        for record in response.answers() {
            match record.data() {
                Some(RData::A(ip)) => return Ok(IpAddr::V4(ip.0)),
                Some(RData::AAAA(ip)) => return Ok(IpAddr::V6(ip.0)),
                _ => {}
            }
        }
    }
    Err("proxy server bootstrap returned no address".into())
}
pub fn outbound(node: &mut Value) -> Result<()> {
    match crate::get("main.bootstrap_enabled").as_str() {
        "0" => return Ok(()),
        "1" => {},
        _ if crate::get("main.ebpf_enabled") == "1" => {},
        _ => return Ok(()),
    }

    let key = if node["settings"]["vnext"].is_array() {
        "vnext"
    } else {
        "servers"
    };
    let Some(servers) = node["settings"][key].as_array() else {
        return Ok(());
    };
    let mut replacements = vec![];
    for (index, server) in servers.iter().enumerate() {
        if let Some(host) = server["address"].as_str() {
            if host.parse::<IpAddr>().is_err() {
                replacements.push((index, host.to_owned(), resolve(host)?));
            }
        }
    }
    for (index, host, ip) in replacements {
        node["settings"][key][index]["address"] = json!(ip.to_string());
        if node["streamSettings"]["security"] == "tls"
            && node["streamSettings"]["tlsSettings"]["serverName"].is_null()
        {
            node["streamSettings"]["tlsSettings"]["serverName"] = json!(host);
        }
        if node["streamSettings"]["network"] == "ws"
            && node["streamSettings"]["wsSettings"]["headers"]["Host"].is_null()
        {
            node["streamSettings"]["wsSettings"]["headers"]["Host"] = json!(host);
        }
        if node["streamSettings"]["network"] == "xhttp"
            && node["streamSettings"]["xhttpSettings"]["host"].is_null()
        {
            node["streamSettings"]["xhttpSettings"]["host"] = json!(host);
        }
    }
    Ok(())
}
