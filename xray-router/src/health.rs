use crate::{ManagedChild, Result};
use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    net::TcpListener,
    process::Stdio,
    time::{Duration, Instant},
};
struct Temporary(String);
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn request() -> Result<Value> {
    let mut bytes = vec![];
    std::io::stdin().take(16385).read_to_end(&mut bytes)?;
    if bytes.len() > 16384 {
        return Err("node test request too large".into());
    }
    let request: Value = serde_json::from_slice(&bytes)?;
    Ok(request)
}

pub fn ping() -> Result<()> {
    let request = request()?;
    let node = request["node"].as_str().ok_or("node name missing")?;
    let outbound = crate::node_outbound(node)?;
    let settings = &outbound["settings"];
    let host = settings["vnext"][0]["address"].as_str()
        .or_else(|| settings["servers"][0]["address"].as_str())
        .or_else(|| settings["address"].as_str())
        .ok_or("node has no server address for ICMP")?;
    let ip: std::net::IpAddr = match host.parse() {
        Ok(ip) => ip,
        Err(_) => crate::bootstrap::resolve(host)?,
    };
    let program = if ip.is_ipv6() { "/bin/ping6" } else { "/bin/ping" };
    let output = std::process::Command::new(program)
        .args(["-c", "1", "-W", "2", &ip.to_string()]).output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let latency = stdout.split_once("time=").and_then(|(_, value)| value.split_whitespace().next())
        .and_then(|value| value.parse::<f64>().ok());
    println!("{}", json!({"success":output.status.success(), "latency_ms":latency}));
    Ok(())
}

pub fn test() -> Result<()> {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    };
    fs::create_dir_all("/var/run/xray-router")?;
    fs::set_permissions("/var/run/xray-router", fs::Permissions::from_mode(0o700))?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open("/var/run/xray-router/node-test.lock")?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("another node test is running".into());
    }
    let request = request()?;
    let node = request["node"].as_str().ok_or("node name missing")?;
    let mut outbounds = Vec::new();
    let outbound = crate::prepared_node(node, "test", &mut outbounds)?;
    outbounds.insert(0, outbound);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let temporary = Temporary(format!("/var/run/xray-router/test-{}.json", std::process::id()));
    crate::atomic(
        &temporary.0,
        &serde_json::to_vec(&json!({"log":{"loglevel":"none"},
        "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":true}}],
        "outbounds":outbounds}))?,
    )?;
    let status = crate::xray_command()
        .args(["config", "check", "--config", &temporary.0])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("Xray rejected test node".into());
    }
    drop(listener);
    let mut core: ManagedChild = crate::spawn_core(&temporary.0, false)?;
    let mut ready = false;
    for _ in 0..30 {
        if core.try_wait()?.is_some() {
            return Err("test core exited".into());
        }
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        return Err("test core not ready".into());
    }
    tokio::runtime::Runtime::new()?.block_on(async {
        let client=reqwest::Client::builder().no_proxy()
            .proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))?)
            .timeout(Duration::from_secs(8)).redirect(reqwest::redirect::Policy::none()).build()?;
        let started=Instant::now();
        let response=client.get("https://www.gstatic.com/generate_204").send().await.map_err(|e|e.without_url())?;
        println!("{}",json!({"success":response.status().as_u16()==204,"latency_ms":started.elapsed().as_millis()}));
        Ok(())
    })
}
