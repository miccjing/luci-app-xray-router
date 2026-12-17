use crate::Result;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use tokio_socks::tcp::Socks5Stream;
#[derive(Clone)]
pub enum Upstream {
    Socket(SocketAddr),
    Url(reqwest::Url),
}
impl Upstream {
    pub fn endpoint(&self) -> String {
        match self {
            Self::Socket(address) => address.to_string(),
            Self::Url(url) => match url.port() {
                Some(port) => format!("{}://{}:{port}", url.scheme(), url.host_str().unwrap_or("")),
                None => format!("{}://{}", url.scheme(), url.host_str().unwrap_or("")),
            },
        }
    }
}
impl From<SocketAddr> for Upstream {
    fn from(value: SocketAddr) -> Self {
        Self::Socket(value)
    }
}
impl std::str::FromStr for Upstream {
    type Err = Box<dyn std::error::Error>;
    fn from_str(text: &str) -> Result<Self> {
        if let Ok(socket) = text.parse() {
            return Ok(Self::Socket(socket));
        }
        let url = reqwest::Url::parse(text)?;
        if !["udp", "tcp", "tls", "https", "quic", "h3"].contains(&url.scheme())
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err("invalid DNS upstream".into());
        }
        Ok(Self::Url(url))
    }
}
pub async fn framed<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    packet: &[u8],
) -> Result<Vec<u8>> {
    stream.write_u16(packet.len() as u16).await?;
    stream.write_all(packet).await?;
    let n = stream.read_u16().await? as usize;
    if n < 12 {
        return Err("truncated DNS response".into());
    }
    let mut bytes = vec![0; n];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}
async fn udp_proxy(packet: &[u8], target: SocketAddr, socks: u16) -> Result<Vec<u8>> {
    let mut control = TcpStream::connect(("127.0.0.1", socks)).await?;
    control.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting).await?;
    if greeting != [5, 0] {
        return Err("SOCKS authentication rejected".into());
    }
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut header = [0; 4];
    control.read_exact(&mut header).await?;
    if header[..3] != [5, 0, 0] {
        return Err("SOCKS UDP association rejected".into());
    }
    let relay_ip = match header[3] {
        1 => {
            let mut ip = [0; 4];
            control.read_exact(&mut ip).await?;
            IpAddr::from(ip)
        }
        4 => {
            let mut ip = [0; 16];
            control.read_exact(&mut ip).await?;
            IpAddr::from(ip)
        }
        _ => return Err("SOCKS UDP relay must return an IP address".into()),
    };
    let relay_port = control.read_u16().await?;
    let relay_ip = if relay_ip.is_unspecified() {
        IpAddr::from([127, 0, 0, 1])
    } else {
        relay_ip
    };
    let relay = SocketAddr::new(relay_ip, relay_port);
    let socket = UdpSocket::bind(if relay.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(relay).await?;
    let mut datagram = vec![0, 0, 0];
    match target.ip() {
        IpAddr::V4(ip) => {
            datagram.push(1);
            datagram.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            datagram.push(4);
            datagram.extend_from_slice(&ip.octets());
        }
    }
    datagram.extend_from_slice(&target.port().to_be_bytes());
    let prefix = datagram.clone();
    datagram.extend_from_slice(packet);
    socket.send(&datagram).await?;
    let mut response = vec![0; 65535];
    let n = socket.recv(&mut response).await?;
    response.truncate(n);
    if !response.starts_with(&prefix) {
        return Err("invalid SOCKS UDP reply or fragmented datagram".into());
    }
    Ok(response[prefix.len()..].to_vec())
}
pub async fn exchange(
    packet: &[u8],
    proxy: bool,
    upstream: &Upstream,
    socks: u16,
) -> Result<Vec<u8>> {
    let response = exchange_once(packet, proxy, upstream, socks).await?;
    let truncated = response.get(2).is_some_and(|flags| flags & 0x02 != 0);
    if !truncated {
        return Ok(response);
    }
    let target = match upstream {
        Upstream::Socket(address) if !proxy => Some(*address),
        Upstream::Url(url) if url.scheme() == "udp" => {
            let host = url.host_str().unwrap_or("").trim_matches(['[', ']']).parse()?;
            Some(SocketAddr::new(host, url.port().unwrap_or(53)))
        }
        _ => None,
    };
    if let Some(target) = target {
        if proxy {
            return framed(Socks5Stream::connect(("127.0.0.1", socks), target).await?, packet).await;
        }
        return framed(TcpStream::connect(target).await?, packet).await;
    }
    Ok(response)
}

// Keep independent connection pools for each SOCKS exit and DNS override.
use std::{collections::HashMap, sync::{Mutex, OnceLock}};

type PoolKey = (Option<u16>, Option<(String, SocketAddr)>);
static CLIENTS: OnceLock<Mutex<HashMap<PoolKey, reqwest::Client>>> = OnceLock::new();

// The local SOCKS ports are reused when the proxy core is replaced.
pub fn retire_proxy_clients() {
    if let Some(mut clients) = CLIENTS.get().and_then(|clients| clients.lock().ok()) {
        clients.retain(|(port, _), _| port.is_none());
    }
}

fn doh_client(
    socks: Option<u16>,
    host: &str,
    address: Option<SocketAddr>,
) -> Result<reqwest::Client> {
    let key = (socks, address.map(|address| (host.to_owned(), address)));
    let mut clients = CLIENTS.get_or_init(Default::default)
        .lock().map_err(|_| "DNS connection pool lock failed")?;
    if let Some(client) = clients.get(&key) {
        return Ok(client.clone());
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .pool_idle_timeout(Duration::from_secs(if socks.is_some() { 120 } else { 30 }))
        .pool_max_idle_per_host(2)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some(address) = address {
        builder = builder.resolve(host, address);
    }
    if let Some(port) = socks {
        builder = builder.proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))?);
    }
    let client = builder.build()?;
    if clients.len() >= 32 {
        clients.clear();
    }
    clients.insert(key, client.clone());
    Ok(client)
}

async fn bootstrap_address(host: &str) -> Result<IpAddr> {
    let host = host.to_owned();
    tokio::task::spawn_blocking(move || crate::bootstrap::resolve(&host).map_err(|error| error.to_string()))
        .await?.map_err(Into::into)
}

async fn exchange_once(
    packet: &[u8],
    proxy: bool,
    upstream: &Upstream,
    socks: u16,
) -> Result<Vec<u8>> {
    let url = match upstream {
        Upstream::Socket(address) => {
            return crate::dns::exchange(packet, proxy, *address, socks).await
        }
        Upstream::Url(url) => url,
    };
    let host = url
        .host_str()
        .ok_or("DNS hostname missing")?
        .trim_matches(['[', ']']);
    let port = url.port().unwrap_or(match url.scheme() {
        "https" => 443,
        "tls" => 853,
        _ => 53,
    });
    let direct_address = None;
    match url.scheme() {
        "quic" | "h3" => {
            let mut resolved = url.clone();
            if host.parse::<IpAddr>().is_err() {
                let ip = bootstrap_address(host).await?;
                resolved.set_host(Some(&ip.to_string()))?;
                if !url.query_pairs().any(|(k, _)| k == "server_name") {
                    resolved.query_pairs_mut().append_pair("server_name", host);
                }
            }
            crate::quic_dns::exchange(packet, proxy, &resolved, socks).await
        }
        "https" => {
            let client = doh_client(proxy.then_some(socks), host, direct_address)?;
            let mut response = client
                .post(url.clone())
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .body(packet.to_vec())
                .send()
                .await?
                .error_for_status()?;
            let mut bytes = vec![];
            while let Some(chunk) = response.chunk().await? {
                if bytes.len() + chunk.len() > 65535 {
                    return Err("DoH response too large".into());
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(bytes)
        }
        "udp" => {
            let target = SocketAddr::new(host.parse()?, port);
            if proxy {
                udp_proxy(packet, target, socks).await
            } else {
                crate::dns::exchange(packet, false, target, socks).await
            }
        }
        "tcp" => {
            if proxy {
                framed(
                    Socks5Stream::connect(("127.0.0.1", socks), (host, port)).await?,
                    packet,
                )
                .await
            } else {
                let stream = if let Some(address) = direct_address {
                    TcpStream::connect(address).await?
                } else {
                    TcpStream::connect((host, port)).await?
                };
                framed(stream, packet).await
            }
        }
        "tls" => {
            let roots = tokio_rustls::rustls::RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            );
            let config = tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
            let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_owned())?;
            if proxy {
                framed(
                    connector
                        .connect(
                            name,
                            Socks5Stream::connect(("127.0.0.1", socks), (host, port)).await?,
                        )
                        .await?,
                    packet,
                )
                .await
            } else {
                let stream = if let Some(address) = direct_address {
                    TcpStream::connect(address).await?
                } else {
                    TcpStream::connect((host, port)).await?
                };
                framed(connector.connect(name, stream).await?, packet).await
            }
        }
        _ => Err("unsupported DNS transport".into()),
    }
}
