//! Isolated Phase 0 probe. The service does not load this example.
use aya::{programs::{tc::TcAttachOptions, LinkOrder, SchedClassifier, TcAttachType}, Ebpf};
#[path = "../src/socket_policy.rs"]
mod socket_policy;
use socket_policy::OwnedPolicy;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
use std::time::Duration;

async fn probe(object: &std::ffi::OsStr) -> Result<()> {
    let args = std::fs::read_link("/proc/self/ns/net")?;
    let host = std::fs::read_link("/proc/1/ns/net")?;
    if args == host { return Err("run the probe inside an isolated network namespace".into()); }
    const IFACE: &str = "exray-lab";
    let mut bpf = Ebpf::load_file(object)?;
    let production = bpf.program("exray_ingress").is_some();
    if production {
        aya::maps::Array::<_, u32>::try_from(bpf.map_mut("SOCKET_MODE").ok_or("missing SOCKET_MODE map")?)?
            .set(0, 1, 0)?;
    }
    let program_name = if production { "exray_ingress" } else { "tcx_socket_probe" };
    let program: &mut SchedClassifier = bpf.program_mut(program_name)
        .ok_or("BPF object is missing tcx_socket_probe")?.try_into()?;
    program.load()?;
    let (connection, handle, _) = rtnetlink::new_connection()?;
    tokio::spawn(connection);
    let mut policy = OwnedPolicy::default();
    let result = async {
        policy.install(&handle).await?;
        let id = program.attach_with_options(IFACE, TcAttachType::Ingress,
            TcAttachOptions::TcxOrder(LinkOrder::default()))?;
        let _link = program.take_link(id)?;
        println!("TCX attached with IPv4 and IPv6 rtnetlink policy");
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = term.recv() => {},
            _ = tokio::signal::ctrl_c() => {},
            _ = tokio::time::sleep(Duration::from_secs(120)) => {},
        }
        Ok(())
    }.await;
    let cleanup = policy.release(&handle).await;
    if production { return result.and(cleanup); }
    let outcomes = aya::maps::PerCpuArray::<_, u64>::try_from(bpf.map("OUTCOMES").ok_or("missing probe counters")?)?;
    for index in 0..4 {
        let total: u64 = outcomes.get(&index, 0)?.iter().sum();
        println!("TCX counter {index}: {total}");
    }
    result.and(cleanup)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let path = std::env::args_os().nth(1).ok_or("usage: tcx_probe BPF_OBJECT")?;
    probe(&path).await
}
