use crate::{command, Result};
use std::{fs::{File, OpenOptions}, io, os::fd::AsRawFd};

pub const INTERFACE: &str = "xraytun";

pub fn open() -> Result<File> {
    let device = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(INTERFACE.as_bytes()) {
        *slot = *byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    if unsafe { libc::ioctl(device.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // The upstream CLI uses a fixed internal TUN MTU of 1500.
    command("/sbin/ip", &["link", "set", "dev", INTERFACE, "mtu", "1500", "up"])?;
    Ok(device)
}
