#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{bpf_sock, bpf_sock_tuple},
    helpers::{bpf_sk_assign, bpf_sk_lookup_udp, bpf_sk_release, bpf_skc_lookup_tcp},
    macros::{classifier, map},
    maps::PerCpuArray,
    programs::TcContext,
};

const MARK: u32 = 0x2000_0000;
const ORIGINAL_PORT: u16 = 18080;
const PROXY_PORT: u16 = 12345;

#[map]
static OUTCOMES: PerCpuArray<u64> = PerCpuArray::with_max_entries(4, 0);

fn count(index: u32) {
    if let Some(counter) = OUTCOMES.get_ptr_mut(index) {
        unsafe { *counter += 1 };
    }
}

#[classifier]
pub fn tcx_socket_probe(ctx: TcContext) -> i32 {
    match assign(&ctx) {
        Ok(true) => 0,   // TCX_PASS
        Ok(false) => -1, // TCX_NEXT
        Err(()) => 2,    // TCX_DROP
    }
}

fn assign(ctx: &TcContext) -> Result<bool, ()> {
    let (ipv4, protocol, transport) = match u16::from_be(ctx.load::<u16>(12).map_err(|_| ())?) {
        0x0800
            if ctx.load::<u8>(14).map_err(|_| ())? == 0x45
                && u16::from_be(ctx.load::<u16>(20).map_err(|_| ())?) & 0x3fff == 0 =>
        {
            (true, ctx.load::<u8>(23).map_err(|_| ())?, 34)
        }
        0x86dd => (false, ctx.load::<u8>(20).map_err(|_| ())?, 54),
        _ => return Ok(false),
    };
    if !matches!(protocol, 6 | 17)
        || ctx.load::<u16>(transport + 2).map_err(|_| ())? != ORIGINAL_PORT.to_be()
    {
        return Ok(false);
    }
    let mut tuple: bpf_sock_tuple = unsafe { core::mem::zeroed() };
    let source_port = ctx.load::<u16>(transport).map_err(|_| ())?;
    let len = if ipv4 {
        let destination = ctx.load::<u32>(30).map_err(|_| ())?;
        if destination.to_ne_bytes() != [198, 18, 0, 10] {
            return Ok(false);
        }
        tuple.__bindgen_anon_1.ipv4.saddr = ctx.load::<u32>(26).map_err(|_| ())?;
        tuple.__bindgen_anon_1.ipv4.daddr = destination;
        tuple.__bindgen_anon_1.ipv4.sport = source_port;
        tuple.__bindgen_anon_1.ipv4.dport = ORIGINAL_PORT.to_be();
        12
    } else {
        let destination = ctx.load::<[u32; 4]>(38).map_err(|_| ())?;
        if destination
            != [
                u32::from_ne_bytes([0x20, 1, 0x0d, 0xb8]),
                0,
                0,
                u32::from_ne_bytes([0, 0, 0, 0x10]),
            ]
        {
            return Ok(false);
        }
        tuple.__bindgen_anon_1.ipv6.saddr = ctx.load::<[u32; 4]>(22).map_err(|_| ())?;
        tuple.__bindgen_anon_1.ipv6.daddr = destination;
        tuple.__bindgen_anon_1.ipv6.sport = source_port;
        tuple.__bindgen_anon_1.ipv6.dport = ORIGINAL_PORT.to_be();
        36
    };
    count(0);
    // Xray can bind a separate transparent UDP socket to the original destination
    // to send replies. Only the configured listener receives client datagrams.
    let mut sk = if protocol == 6 {
        lookup(ctx, &mut tuple, len, protocol)
    } else {
        core::ptr::null_mut()
    };
    if sk.is_null() {
        // Only modify the lookup tuple. The packet sent to Xray keeps its original destination.
        if ipv4 {
            tuple.__bindgen_anon_1.ipv4.daddr = u32::from_ne_bytes([10, 222, 0, 1]);
            tuple.__bindgen_anon_1.ipv4.dport = PROXY_PORT.to_be();
        } else {
            tuple.__bindgen_anon_1.ipv6.daddr = [
                u32::from_ne_bytes([0xfd, 0x22, 0, 0]),
                0,
                0,
                u32::from_ne_bytes([0, 0, 0, 1]),
            ];
            tuple.__bindgen_anon_1.ipv6.dport = PROXY_PORT.to_be();
        }
        sk = lookup(ctx, &mut tuple, len, protocol);
    }
    if sk.is_null() {
        count(1);
        return Err(());
    }
    let status = unsafe { bpf_sk_assign(ctx.skb.skb.cast(), sk.cast(), 0) };
    unsafe { bpf_sk_release(sk.cast()) };
    if status != 0 {
        count(2);
        return Err(());
    }
    count(3);
    unsafe { (*ctx.skb.skb).mark |= MARK };
    Ok(true)
}

#[inline(always)]
fn lookup(ctx: &TcContext, tuple: &mut bpf_sock_tuple, len: u32, protocol: u8) -> *mut bpf_sock {
    unsafe {
        if protocol == 6 {
            bpf_skc_lookup_tcp(ctx.skb.skb.cast(), tuple, len, u64::MAX, 0)
        } else {
            bpf_sk_lookup_udp(ctx.skb.skb.cast(), tuple, len, u64::MAX, 0)
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
