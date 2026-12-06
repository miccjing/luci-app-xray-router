use crate::Result;
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::{fd::OwnedFd, unix::{fs::OpenOptionsExt, net::UnixStream}},
    process::{Command, ExitStatus, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
pub struct Ready(u32);
impl Ready {
    pub fn new(node: &str, group: &str, scheduled: bool) -> Result<Self> {
        let pid = std::process::id();
        crate::atomic(
            "/var/run/xray-router/state.json",
            &serde_json::to_vec(&json!({"pid":pid,"ready":true,"node":node,"group":group,"scheduled":scheduled}))?,
        )?;
        Ok(Self(pid))
    }
}
impl Drop for Ready {
    fn drop(&mut self) {
        let state = fs::read("/var/run/xray-router/state.json")
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        if state.is_some_and(|s| s["pid"].as_u64() == Some(u64::from(self.0))) {
            let _ = fs::remove_file("/var/run/xray-router/state.json");
        }
    }
}
pub fn event(kind: &str) {
    event_detail(kind, "");
}

pub fn event_detail(kind: &str, detail: &str) {
    let path = "/var/run/xray-router/events.json";
    let Ok(lock) = fs::OpenOptions::new()
        .create(true).append(true).mode(0o600).open("/var/run/xray-router/events.lock") else { return; };
    if lock.lock().is_err() {
        return;
    }
    let mut events = fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<Value>>(&b).ok())
        .unwrap_or_default();
    events.push(json!({"time":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),"event":kind,"detail": detail.chars().take(1024).collect::<String>()}));
    if events.len() > 128 {
        events.drain(..events.len() - 128);
    }
    if let Ok(bytes) = serde_json::to_vec(&events) {
        let _ = crate::atomic(path, &bytes);
    }
}
const CORE_LOG_PATH: &str = "/var/run/xray-router/core.log";
const CORE_LOG_PREVIOUS: &str = "/var/run/xray-router/core.log.previous";
const CORE_LOG_LIMIT: u64 = 64 * 1024;

pub fn capture_core_logs() -> Result<(Stdio, Stdio, std::thread::JoinHandle<()>)> {
    let (reader, writer) = UnixStream::pair()?;
    let stderr = writer.try_clone()?;
    open_core_log()?;
    let worker = std::thread::Builder::new().name("xray-router-core-log".into()).spawn(move || {
        if let Err(error) = write_core_log(reader) {
            eprintln!("xray-router: core log capture failed: {error}");
        }
    })?;
    Ok((Stdio::from(OwnedFd::from(writer)), Stdio::from(OwnedFd::from(stderr)), worker))
}

pub fn check_core_config(mut command: Command, path: &str) -> std::io::Result<ExitStatus> {
    let result = command.args(["config", "check", "--config", path]).output()?;
    if !result.status.success() {
        if let Err(error) = record_core_check_failure(&result) {
            eprintln!("xray-router: could not save core diagnostics: {error}");
        }
    }
    Ok(result.status)
}

fn record_core_check_failure(result: &std::process::Output) -> Result<()> {
    let mut buffer = format!("xray-rust config check failed ({})\n", result.status).into_bytes();
    for output in [&result.stdout, &result.stderr] {
        if !output.is_empty() {
            buffer.extend_from_slice(&output[..output.len().min(4096)]);
            buffer.push(b'\n');
        }
    }
    write_core_log(buffer.as_slice())?;
    Ok(())
}

fn open_core_log() -> std::io::Result<fs::File> {
    fs::OpenOptions::new().create(true).append(true).mode(0o600).open(CORE_LOG_PATH)
}

fn write_core_log(reader: impl Read) -> std::io::Result<()> {
    let lock = fs::OpenOptions::new().create(true).append(true).mode(0o600)
        .open("/var/run/xray-router/core.log.lock")?;
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        if (&mut reader).take(4096).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if !line.ends_with(b"\n") {
            line.push(b'\n');
        }
        lock.lock()?;
        let mut log = open_core_log()?;
        if log.metadata()?.len() + line.len() as u64 > CORE_LOG_LIMIT {
            fs::rename(CORE_LOG_PATH, CORE_LOG_PREVIOUS)?;
            log = open_core_log()?;
        }
        log.write_all(&line)?;
        lock.unlock()?;
    }
}

pub fn logs() -> Result<Value> {
    let events: Vec<Value> = fs::read("/var/run/xray-router/events.json")
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let core = [CORE_LOG_PREVIOUS, CORE_LOG_PATH].map(|path| {
        fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()).unwrap_or_default()
    });
    let mut payload = 0;
    let core_lines: Vec<_> = core.iter().flat_map(|part| part.lines()).rev().take(200)
        .take_while(|line| {
            payload += line.len();
            payload <= 20 * 1024
        }).collect();
    let events: Vec<_> = events.into_iter().rev().take(40).rev().collect();
    Ok(json!({"events":events,"core":core_lines}))
}
pub fn diagnostics() -> Value {
    let interfaces = fs::read_dir("/sys/class/net")
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let available = |path| fs::metadata(path).is_ok();
    json!({"architecture":std::env::consts::ARCH,
        "kernel":fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim(),
        "btf":available("/sys/kernel/btf/vmlinux"),"tun":available("/dev/net/tun"),
        "xray":available("/usr/bin/xray-rust"),"ebpf_object":available("/usr/lib/xray-router/xray-router-ebpf.o"),
        "interfaces":interfaces,
        "flow_offloading":crate::command("uci",&["-q","get","firewall.@defaults[0].flow_offloading"]).unwrap_or_default().trim(),
        "hardware_flow_offloading":crate::command("uci",&["-q","get","firewall.@defaults[0].flow_offloading_hw"]).unwrap_or_default().trim(),
        "memory":fs::read_to_string("/proc/meminfo").unwrap_or_default().lines().take(3).collect::<Vec<_>>(),
        "tcx_state":fs::read("/var/run/xray-router/tcx-state.json").ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok())})
}
pub fn connections() -> Result<Value> {
    if let Ok(bytes) = fs::read("/var/run/xray-router/connections.json") {
        if let Ok(value) = serde_json::from_slice(&bytes) {
            return Ok(value);
        }
    }
    let file = match fs::File::open("/proc/net/nf_conntrack") {
        Ok(file) => file,
        Err(_) => return Ok(json!({"available":false,"connections":[]})),
    };
    let mut connections = vec![];
    for line in BufReader::new(file.take(1024 * 1024)).lines().take(2048) {
        let line = line?;
        let parts: Vec<_> = line.split_whitespace().collect();
        let mut values = serde_json::Map::new();
        for part in &parts {
            if let Some((key, value)) = part.split_once('=') {
                if ["src", "dst", "sport", "dport", "bytes", "packets"].contains(&key) {
                    values.entry(key.to_owned()).or_insert(json!(value));
                }
            }
        }
        values.insert("protocol".into(), json!(parts.get(2).unwrap_or(&"unknown")));
        connections.push(Value::Object(values));
    }
    Ok(json!({"available":true,"connections":connections,"limit":2048}))
}
