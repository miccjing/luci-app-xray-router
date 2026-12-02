#![no_std]
#![no_main]
#[path="../../src/abi.rs"]
mod abi;
use abi::{FlowKey,FlowValue,ABI_VERSION};
use aya_ebpf::{maps::LruPerCpuHashMap,helpers::bpf_ktime_get_ns};
#[map]
static FLOWS:LruPerCpuHashMap<FlowKey,FlowValue>=LruPerCpuHashMap::with_max_entries(8192,0);
use aya_ebpf::{macros::{classifier, map}, maps::{Array, PerCpuArray}, programs::TcContext,
    helpers::{bpf_redirect, bpf_sk_assign, bpf_sk_lookup_udp, bpf_sk_release, bpf_skc_lookup_tcp}, bindings::{bpf_sock, bpf_sock_tuple}};
use aya_ebpf::maps::{LpmTrie, lpm_trie::Key, HashMap,LruHashMap};
#[map]
static DNS4:LruHashMap<u32,u64>=LruHashMap::with_max_entries(32768,0);
#[map]
static DNS6:LruHashMap<[u8;16],u64>=LruHashMap::with_max_entries(32768,0);
#[map]
static SOURCE4: LpmTrie<u32,u32> = LpmTrie::with_max_entries(2048,0);
#[map]
static SOURCE6: LpmTrie<[u8;16],u32> = LpmTrie::with_max_entries(2048,0);
#[map]
static MACS: HashMap<[u8;6],u32> = HashMap::with_max_entries(2048,0);
#[map]
static DIRECT4: LpmTrie<u32,u32> = LpmTrie::with_max_entries(131072,0);
#[map]
static BLOCK4: LpmTrie<u32,u32> = LpmTrie::with_max_entries(32768,0);
#[map]
static DIRECT6: LpmTrie<[u8;16],u32> = LpmTrie::with_max_entries(131072,0);
#[map]
static BLOCK6: LpmTrie<[u8;16],u32> = LpmTrie::with_max_entries(32768,0);

#[map]
static IP_TCP4: LpmTrie<u32, u32> = LpmTrie::with_max_entries(131072, 1);
#[map]
static IP_UDP4: LpmTrie<u32, u32> = LpmTrie::with_max_entries(131072, 1);
#[map]
static IP_TCP6: LpmTrie<[u8; 16], u32> = LpmTrie::with_max_entries(131072, 1);
#[map]
static IP_UDP6: LpmTrie<[u8; 16], u32> = LpmTrie::with_max_entries(131072, 1);

#[inline(always)]
fn ordered_ip_direct(flow: &FlowKey, now: u64) -> bool {
    if flow.family == 4 {
        let dst = u32::from_ne_bytes([flow.destination[0], flow.destination[1], flow.destination[2], flow.destination[3]]);
        let key = Key::new(32, dst);
        let result = if flow.protocol == 6 { IP_TCP4.get(&key) } else { IP_UDP4.get(&key) };
        result.copied() == Some(1)
            && !unsafe { DNS4.get(&dst).copied() }.is_some_and(|expires| expires > now)
    } else {
        let key = Key::new(128, flow.destination);
        let result = if flow.protocol == 6 { IP_TCP6.get(&key) } else { IP_UDP6.get(&key) };
        result.copied() == Some(1)
            && !unsafe { DNS6.get(&flow.destination).copied() }.is_some_and(|expires| expires > now)
    }
}

#[map]
static SOCKET_MODE: Array<u32> = Array::with_max_entries(1, 0);
#[map]
static TARGET: Array<u32> = Array::with_max_entries(1, 0);
#[map]
static PROXY_FLOWS: LruHashMap<FlowKey, u64> = LruHashMap::with_max_entries(8192, 0);
#[map]
static COUNTERS: PerCpuArray<u64> = PerCpuArray::with_max_entries(7, 0);
fn count(action: u32, length: u32) {
    unsafe {
        if let Some(v) = COUNTERS.get_ptr_mut(action * 2) { *v += 1; }
        if let Some(v) = COUNTERS.get_ptr_mut(action * 2 + 1) { *v += length as u64; }
    }
}
fn classify(ctx: &TcContext) -> Result<bool, ()> {
    let mac = ctx.load::<[u8;6]>(6).map_err(|_| ())?;
    if let Some(action) = unsafe { MACS.get(&mac) } {
        if *action == 0 { return Ok(false); }
        if *action == 2 { return Err(()); }
    }
    let mut offset = 14;
    let mut proto = u16::from_be(ctx.load::<u16>(12).map_err(|_| ())?);
    for _ in 0..2 {
        if proto == 0x8100 || proto == 0x88a8 {
            proto = u16::from_be(ctx.load::<u16>(offset + 2).map_err(|_| ())?);
            offset += 4;
        }
    }
    match proto {
        0x0800 => {
            let version = ctx.load::<u8>(offset).map_err(|_| ())?;
            if version >> 4 != 4 || version & 15 < 5 { return Err(()); }
            let source = ctx.load::<u32>(offset+12).map_err(|_| ())?;
            if let Some(action) = SOURCE4.get(&Key::new(32,source)) {
                if *action == 0 { return Ok(false); }
                if *action == 2 { return Err(()); }
            }
            let raw = ctx.load::<u32>(offset+16).map_err(|_| ())?;
            if DIRECT4.get(&Key::new(32,raw)).is_some() { return Ok(false); }
            if BLOCK4.get(&Key::new(32,raw)).is_some() { return Err(()); }
            let protocol=ctx.load::<u8>(offset+9).map_err(|_| ())?;
            if (protocol==6 || protocol==17) && unsafe {DNS4.get(&raw).copied()}.is_some_and(|expires|expires>unsafe {bpf_ktime_get_ns()}) {return Ok(true);}
            let dst = u32::from_be(ctx.load::<u32>(offset+16).map_err(|_| ())?);
            // Keep local, multicast and private destinations in the kernel.
            if dst >> 24 == 10 || dst >> 24 == 127 || dst >> 24 == 0 ||
                dst >> 20 == 0xac1 || dst >> 16 == 0xc0a8 ||
                dst >> 16 == 0xa9fe || dst >> 28 >= 14 { return Ok(false); }
            let protocol = ctx.load::<u8>(offset+9).map_err(|_| ())?;
            // Fragments go to the same TUN as their original packets.
            Ok(protocol == 6 || protocol == 17)
        }
        0x86dd => {
            if ctx.load::<u8>(offset).map_err(|_| ())? >> 4 != 6 { return Err(()); }
            let source = ctx.load::<[u8;16]>(offset+8).map_err(|_| ())?;
            if let Some(action) = SOURCE6.get(&Key::new(128,source)) {
                if *action == 0 { return Ok(false); }
                if *action == 2 { return Err(()); }
            }
            let raw = ctx.load::<[u8;16]>(offset+24).map_err(|_| ())?;
            if DIRECT6.get(&Key::new(128,raw)).is_some() { return Ok(false); }
            if BLOCK6.get(&Key::new(128,raw)).is_some() { return Err(()); }
            let next=ctx.load::<u8>(offset+6).map_err(|_| ())?;
            if (next==6 || next==17 || next==0 || next==43 || next==44 || next==51 || next==60) &&
                unsafe {DNS6.get(&raw).copied()}.is_some_and(|expires|expires>unsafe {bpf_ktime_get_ns()}) {return Ok(true);}
            let first = ctx.load::<u8>(offset+24).map_err(|_| ())?;
            let upper = u64::from_be(ctx.load::<u64>(offset+24).map_err(|_| ())?);
            let lower = u64::from_be(ctx.load::<u64>(offset+32).map_err(|_| ())?);
            if first == 0xff || first & 0xfe == 0xfc || upper >> 54 == 0x3fa ||
                (upper == 0 && lower <= 1) { return Ok(false); }
            let mut protocol = ctx.load::<u8>(offset+6).map_err(|_| ())?;
            let mut cursor = offset+40;
            for _ in 0..8 {
                if protocol==0 || protocol==43 || protocol==60 || protocol==51 {
                    let next=ctx.load::<u8>(cursor).map_err(|_| ())?;
                    let size=ctx.load::<u8>(cursor+1).map_err(|_| ())? as usize;
                    cursor += if protocol==51 {(size+2)*4} else {(size+1)*8};
                    if cursor>ctx.len() as usize { return Err(()); }
                    protocol=next;
                } else if protocol==44 {
                    protocol=ctx.load::<u8>(cursor).map_err(|_| ())?;
                    cursor+=8;
                    if cursor>ctx.len() as usize { return Err(()); }
                    break;
                } else { break; }
            }
            if protocol==50 || protocol==0 || protocol==43 || protocol==60 || protocol==51 {
                return Err(());
            }
            Ok(protocol == 6 || protocol == 17)
        }
        _ => Ok(false)
    }
}
#[classifier]
pub fn exray_ingress(ctx: TcContext) -> i32 {
    let parsed=flow_key(&ctx);
    let flags=parsed.as_ref().map(|(_,flags)|*flags).unwrap_or(0);
    let key=parsed.map(|(key,_)|key);
    // Let the prerouting DNS rule handle port 53 before directing traffic to TUN.
    if key.as_ref().is_some_and(|flow| u16::from_be(flow.destination_port) == 53) {
        return -1;
    }
    let now=unsafe {bpf_ktime_get_ns()};
    let mut cached=key.as_ref().and_then(|key| FLOWS.get_ptr_mut(key)).and_then(|value| unsafe {
        let timeout=if key.as_ref().is_some_and(|k|k.protocol==6) {300_000_000_000u64}else{30_000_000_000};
        if (*value).version==ABI_VERSION && now.saturating_sub((*value).seen_ns)<timeout {
            Some((*value).action)
        } else {None}
    });
    if flags&2!=0 && flags&16==0 {cached=None;}
    if cached==Some(0) {
        if let Some(key)=key.as_ref().filter(|key|key.protocol==17) {
            let expires=if key.family==4 {
                unsafe {DNS4.get(&u32::from_ne_bytes([key.destination[0],key.destination[1],key.destination[2],key.destination[3]])).copied()}
            } else {unsafe {DNS6.get(&key.destination).copied()}};
            if expires.is_some_and(|expires|expires>now) {cached=None;}
        }
    }
    let action=cached.unwrap_or_else(||match classify(&ctx) {
        Ok(false) => 0,
        Ok(true) if key.as_ref().is_some_and(|flow| ordered_ip_direct(flow, now)) => 0,
        Ok(true) => 1,
        Err(_) => 2,
    });
    if let Some(key)=key.as_ref() {
        if cached.is_none() {
            let _=FLOWS.insert(key,&FlowValue {action,version:ABI_VERSION,state:0,reserved:0,packets:0,bytes:0,seen_ns:now},0);
        }
        if let Some(value)=FLOWS.get_ptr_mut(key) {
            unsafe {
                (*value).packets+=1;
                (*value).bytes+=ctx.len() as u64;
                (*value).seen_ns=now;
                if key.protocol==6 {
                    if flags&4!=0 {(*value).state=4;}
                    else if flags&1!=0 {(*value).state=3;}
                    else if flags&2!=0 {(*value).state=1;}
                    else if flags&16!=0 && (*value).state<3 {(*value).state=2;}
                }
            }
        }
    }
    match action {
        0 => {
            count(0, ctx.len());
            -1
        }
        1 => {
            if SOCKET_MODE.get(0).copied() != Some(1) {
                let target = TARGET.get(0).copied().unwrap_or(0);
                if target == 0 {
                    count(2, ctx.len());
                    return 2;
                }
                if let Some(key) = key.as_ref() {
                    let _ = PROXY_FLOWS.insert(key, &now, 0);
                }
                count(1, ctx.len());
                return unsafe { bpf_redirect(target, 0) as i32 };
            }
            if let Some(key) = key.as_ref().filter(|key| assign_socket(&ctx, key)) {
                let _ = PROXY_FLOWS.insert(key, &now, 0);
                count(1, ctx.len());
                0
            } else {
                count(2, ctx.len());
                2
            }
        }
        _ => { count(2,ctx.len()); 2 }
    }
}
#[classifier]
pub fn exray_egress(ctx: TcContext) -> i32 {
    if let Some((mut key, _)) = flow_key(&ctx) {
        core::mem::swap(&mut key.source, &mut key.destination);
        core::mem::swap(&mut key.source_port, &mut key.destination_port);
        if let Ok(mac) = ctx.load::<[u8; 6]>(0) {
            key.mac = mac;
            let now = unsafe { bpf_ktime_get_ns() };
            let ttl = if key.protocol == 6 { 300_000_000_000 } else { 60_000_000_000 };
            if unsafe { PROXY_FLOWS.get(&key).copied() }.is_some_and(|seen| now.saturating_sub(seen) < ttl) {
                let _ = PROXY_FLOWS.insert(&key, &now, 0);
                if let Some(bytes) = COUNTERS.get_ptr_mut(6) {
                    unsafe { *bytes += ctx.len() as u64; }
                }
            }
        }
    }
    -1
}

#[inline(always)]
fn socket_lookup(ctx: &TcContext, tuple: &mut bpf_sock_tuple, len: u32, tcp: bool) -> *mut bpf_sock {
    unsafe {
        if tcp {
            bpf_skc_lookup_tcp(ctx.skb.skb.cast(), tuple, len, u64::MAX, 0)
        } else {
            bpf_sk_lookup_udp(ctx.skb.skb.cast(), tuple, len, u64::MAX, 0)
        }
    }
}

#[inline(always)]
fn assign_socket(ctx: &TcContext, key: &FlowKey) -> bool {
    let mut tuple: bpf_sock_tuple = unsafe { core::mem::zeroed() };
    let tcp = key.protocol == 6;
    let ipv4 = key.family == 4;
    let len = if ipv4 {
        tuple.__bindgen_anon_1.ipv4.saddr = u32::from_ne_bytes([key.source[0], key.source[1], key.source[2], key.source[3]]);
        tuple.__bindgen_anon_1.ipv4.daddr = u32::from_ne_bytes([key.destination[0], key.destination[1], key.destination[2], key.destination[3]]);
        tuple.__bindgen_anon_1.ipv4.sport = key.source_port;
        tuple.__bindgen_anon_1.ipv4.dport = key.destination_port;
        12
    } else {
        tuple.__bindgen_anon_1.ipv6.saddr = unsafe { core::mem::transmute(key.source) };
        tuple.__bindgen_anon_1.ipv6.daddr = unsafe { core::mem::transmute(key.destination) };
        tuple.__bindgen_anon_1.ipv6.sport = key.source_port;
        tuple.__bindgen_anon_1.ipv6.dport = key.destination_port;
        36
    };
    let mut socket = if tcp { socket_lookup(ctx, &mut tuple, len, tcp) } else { core::ptr::null_mut() };
    if socket.is_null() {
        if ipv4 {
            tuple.__bindgen_anon_1.ipv4.dport = 12345u16.to_be();
        } else {
            tuple.__bindgen_anon_1.ipv6.dport = 12345u16.to_be();
        }
        socket = socket_lookup(ctx, &mut tuple, len, tcp);
    }
    if socket.is_null() { return false; }
    let assigned = unsafe { bpf_sk_assign(ctx.skb.skb.cast(), socket.cast(), 0) };
    unsafe { bpf_sk_release(socket.cast()) };
    if assigned != 0 { return false; }
    unsafe { (*ctx.skb.skb).mark |= 0x2000_0000; }
    true
}

fn flow_key(ctx:&TcContext) -> Option<(FlowKey,u8)> {
    let mut key=FlowKey {source:[0;16],destination:[0;16],source_port:0,destination_port:0,
        mac:ctx.load::<[u8;6]>(6).ok()?,protocol:0,family:0,interface:unsafe {(*ctx.skb.skb).ifindex}};
    let mut offset=14;
    let mut eth=u16::from_be(ctx.load::<u16>(12).ok()?);
    for _ in 0..2 {
        if eth==0x8100 || eth==0x88a8 {eth=u16::from_be(ctx.load::<u16>(offset+2).ok()?);offset+=4;}
    }
    let transport;
    if eth==0x0800 {
        let header=ctx.load::<u8>(offset).ok()?;
        if header>>4!=4 || header&15<5 || u16::from_be(ctx.load::<u16>(offset+6).ok()?)&0x3fff!=0 {return None;}
        key.family=4;key.protocol=ctx.load::<u8>(offset+9).ok()?;
        key.source[..4].copy_from_slice(&ctx.load::<[u8;4]>(offset+12).ok()?);
        key.destination[..4].copy_from_slice(&ctx.load::<[u8;4]>(offset+16).ok()?);
        transport=offset+(header as usize&15)*4;
    } else if eth==0x86dd {
        key.family=6;key.protocol=ctx.load::<u8>(offset+6).ok()?;
        key.source=ctx.load::<[u8;16]>(offset+8).ok()?;
        key.destination=ctx.load::<[u8;16]>(offset+24).ok()?;
        let mut cursor = offset + 40;
        for _ in 0..8 {
            if !matches!(key.protocol, 0 | 43 | 51 | 60) { break; }
            let next = ctx.load::<u8>(cursor).ok()?;
            let size = ctx.load::<u8>(cursor + 1).ok()? as usize;
            cursor += if key.protocol == 51 { (size + 2) * 4 } else { (size + 1) * 8 };
            if cursor > ctx.len() as usize { return None; }
            key.protocol = next;
        }
        transport = cursor;
    } else {return None;}
    if key.protocol!=6 && key.protocol!=17 {return None;}
    key.source_port=ctx.load::<u16>(transport).ok()?;
    key.destination_port=ctx.load::<u16>(transport+2).ok()?;
    let flags=if key.protocol==6 {ctx.load::<u8>(transport+13).ok()?}else{0};
    Some((key,flags))
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
