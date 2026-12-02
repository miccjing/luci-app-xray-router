//! DNS observations may promote destinations to PROXY, never to global DIRECT.
use crate::Result;
use aya::maps::{HashMap, Map, MapData};
use std::{
    net::IpAddr,
    sync::{Mutex, OnceLock},
};
type Maps = (HashMap<MapData, u32, u64>, HashMap<MapData, [u8; 16], u64>);
static MAPS: OnceLock<Mutex<Option<Maps>>> = OnceLock::new();
pub fn install(v4: Map, v6: Map) -> Result<()> {
    let mut slot = MAPS
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| "DNS map lock poisoned")?;
    *slot = Some((HashMap::try_from(v4)?, HashMap::try_from(v6)?));
    Ok(())
}
pub fn publish(ip: IpAddr, ttl: u32) -> Result<()> {
    match ip {
        IpAddr::V4(ip) if ip.octets()[0] == 0 || ip.octets()[0] >= 224 => return Ok(()),
        IpAddr::V4(ip)
            if ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_unspecified() =>
        {
            return Ok(())
        }
        IpAddr::V6(ip)
            if ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified() =>
        {
            return Ok(())
        }
        _ => {}
    }
    static REQUIRED: OnceLock<bool> = OnceLock::new();
    let required = *REQUIRED.get_or_init(|| crate::get("main.ebpf_enabled") == "1");
    let mut slot = MAPS
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| "DNS map lock poisoned")?;
    let Some((v4, v6)) = slot.as_mut() else {
        return if required {
            Err("DNS policy maps are not ready".into())
        } else {
            Ok(())
        };
    };
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
        return Err("monotonic clock unavailable".into());
    }
    let expires = (time.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(time.tv_nsec as u64)
        .saturating_add(u64::from(ttl.clamp(1, 86400)) * 1_000_000_000);
    match ip {
        IpAddr::V4(ip) => v4.insert(u32::from_ne_bytes(ip.octets()), expires, 0)?,
        IpAddr::V6(ip) => v6.insert(ip.octets(), expires, 0)?,
    }
    Ok(())
}
