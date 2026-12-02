use crate::Result;
use std::{fs};
pub struct Recovery {
    snapshot: Option<Vec<u8>>,
    committed: bool,
}
impl Recovery {
    pub fn begin() -> Self {
        Self {
            snapshot: if std::env::var_os("XRAY_ROUTER_UCI_DIR").is_none() {
                fs::read("/etc/config/xray-router").ok()
            } else {
                None
            },
            committed: false,
        }
    }
    pub fn commit(&mut self) -> Result<()> {
        if let Some(bytes) = self.snapshot.as_ref() {
            crate::atomic("/var/run/xray-router/last-good.uci", bytes)?;
        }
        self.committed = true;
        Ok(())
    }
}
impl Drop for Recovery {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Some(snapshot) = self.snapshot.as_ref() {
            if let Ok(good) = fs::read("/var/run/xray-router/last-good.uci") {
                if &good != snapshot
                    && fs::read("/etc/config/xray-router").ok().as_ref() == Some(snapshot)
                    && crate::atomic("/etc/config/xray-router", &good).is_ok()
                {
                    crate::system::event("configuration_rolled_back");
                }
            }
        }
    }
}
