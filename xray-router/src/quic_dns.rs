//! QUIC DNS over native UDP or a real SOCKS5 UDP association.
use crate::Result;
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, UdpPoller,
};
use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
struct AbortDriver(tokio::task::AbortHandle);
impl Drop for AbortDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug)]
struct SocksUdp {
    socket: UdpSocket,
    _control: TcpStream,
    target: SocketAddr,
    prefix: Vec<u8>,
    scratch: Mutex<Vec<u8>>,
}
#[derive(Debug)]
struct Poller(Arc<SocksUdp>);
impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.socket.poll_send_ready(cx)
    }
}
impl AsyncUdpSocket for SocksUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.target || transmit.segment_size.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected QUIC destination or segmentation",
            ));
        }
        let mut datagram = Vec::with_capacity(self.prefix.len() + transmit.contents.len());
        datagram.extend_from_slice(&self.prefix);
        datagram.extend_from_slice(transmit.contents);
        self.socket.try_send(&datagram).map(|_| ())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut scratch = match self.scratch.lock() {
            Ok(v) => v,
            Err(_) => return Poll::Ready(Err(io::Error::other("UDP buffer lock poisoned"))),
        };
        for _ in 0..8 {
            match self.socket.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                _ => {}
            }
            match self.socket.try_recv(&mut scratch) {
                Ok(n) => {
                    if !scratch[..n].starts_with(&self.prefix) {
                        continue;
                    }
                    let body = &scratch[self.prefix.len()..n];
                    if bufs.is_empty() || meta.is_empty() || body.len() > bufs[0].len() {
                        continue;
                    }
                    bufs[0][..body.len()].copy_from_slice(body);
                    meta[0] = RecvMeta {
                        addr: self.target,
                        len: body.len(),
                        stride: body.len(),
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
async fn socks_socket(target: SocketAddr, port: u16) -> Result<Arc<dyn AsyncUdpSocket>> {
    let mut control = TcpStream::connect(("127.0.0.1", port)).await?;
    control.write_all(&[5, 1, 0]).await?;
    let mut answer = [0; 2];
    control.read_exact(&mut answer).await?;
    if answer != [5, 0] {
        return Err("SOCKS authentication rejected".into());
    }
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut header = [0; 4];
    control.read_exact(&mut header).await?;
    if header[..3] != [5, 0, 0] {
        return Err("SOCKS UDP association rejected".into());
    }
    let ip = match header[3] {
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
        _ => return Err("SOCKS relay must return an IP address".into()),
    };
    let port = control.read_u16().await?;
    let ip = if ip.is_unspecified() {
        IpAddr::from([127, 0, 0, 1])
    } else {
        ip
    };
    let relay = SocketAddr::new(ip, port);
    let socket = UdpSocket::bind(if relay.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(relay).await?;
    let mut prefix = vec![0, 0, 0];
    match target.ip() {
        IpAddr::V4(ip) => {
            prefix.push(1);
            prefix.extend_from_slice(&ip.octets())
        }
        IpAddr::V6(ip) => {
            prefix.push(4);
            prefix.extend_from_slice(&ip.octets())
        }
    }
    prefix.extend_from_slice(&target.port().to_be_bytes());
    Ok(Arc::new(SocksUdp {
        socket,
        _control: control,
        target,
        prefix,
        scratch: Mutex::new(vec![0; 65535]),
    }))
}
pub async fn exchange(
    packet: &[u8],
    proxy: bool,
    url: &reqwest::Url,
    socks: u16,
) -> Result<Vec<u8>> {
    let host = url
        .host_str()
        .ok_or("QUIC DNS host missing")?
        .trim_matches(['[', ']']);
    // Explicit IP avoids resolver bootstrap loops. server_name supplies TLS SNI when required.
    let ip: IpAddr = host
        .parse()
        .map_err(|_| "QUIC DNS requires an IP endpoint and optional server_name query parameter")?;
    let is_h3 = url.scheme() == "h3";
    let remote = SocketAddr::new(ip, url.port().unwrap_or(if is_h3 { 443 } else { 853 }));
    let server_name = url
        .query_pairs()
        .find(|(k, _)| k == "server_name")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| host.into());
    let mut endpoint = if proxy {
        quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socks_socket(remote, socks).await?,
            Arc::new(quinn::TokioRuntime),
        )?
    } else {
        quinn::Endpoint::client(if ip.is_ipv4() {
            "0.0.0.0:0".parse()?
        } else {
            "[::]:0".parse()?
        })?
    };
    let roots = tokio_rustls::rustls::RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    );
    let mut crypto = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![if is_h3 {
        b"h3".to_vec()
    } else {
        b"doq".to_vec()
    }];
    let config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?,
    ));
    endpoint.set_default_client_config(config);
    let connection = endpoint.connect(remote, &server_name)?.await?;
    let result = if !is_h3 {
        let (mut send, mut recv) = connection.open_bi().await?;
        let mut query = packet.to_vec();
        if query.len() < 12 {
            return Err("invalid DNS message".into());
        }
        query[..2].fill(0);
        send.write_all(&(query.len() as u16).to_be_bytes()).await?;
        send.write_all(&query).await?;
        send.finish()?;
        let mut size = [0; 2];
        recv.read_exact(&mut size).await?;
        let size = u16::from_be_bytes(size) as usize;
        if size < 12 {
            return Err("truncated DoQ response".into());
        }
        let mut response = vec![0; size];
        recv.read_exact(&mut response).await?;
        if response[..2] != [0, 0] {
            return Err("DoQ response id must be zero".into());
        }
        response[..2].copy_from_slice(&packet[..2]);
        response
    } else {
        use bytes::Buf;
        let (mut driver, mut client) =
            h3::client::new(h3_quinn::Connection::new(connection.clone())).await?;
        let driver = tokio::spawn(async move { driver.wait_idle().await });
        let _abort = AbortDriver(driver.abort_handle());
        let authority = if server_name.contains(':') {
            format!("[{server_name}]")
        } else {
            server_name.clone()
        };
        let mut request_url =
            reqwest::Url::parse(&format!("https://{authority}:{}", remote.port()))?;
        request_url.set_path(url.path());
        let request = http::Request::post(request_url.as_str())
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(())?;
        let mut stream = client.send_request(request).await?;
        stream
            .send_data(bytes::Bytes::copy_from_slice(packet))
            .await?;
        stream.finish().await?;
        let response = stream.recv_response().await?;
        if !response.status().is_success() {
            driver.abort();
            return Err(format!("DoH3 server rejected request: {}", response.status()).into());
        }
        let mut body = vec![];
        while let Some(mut chunk) = stream.recv_data().await? {
            if body.len() + chunk.remaining() > 65535 {
                driver.abort();
                return Err("DoH3 response too large".into());
            }
            let n = chunk.remaining();
            body.extend_from_slice(&chunk.copy_to_bytes(n));
        }
        driver.abort();
        body
    };
    connection.close(0u32.into(), b"complete");
    endpoint.close(0u32.into(), b"complete");
    Ok(result)
}
