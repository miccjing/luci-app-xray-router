use crate::Result;
use std::{fs};
pub struct Recovery {
    snapshot: Option<Vec<u8>>,
    committed: bool,
}
impl Recovery {
    pub fn begin() -> Self {
        Self {
            snapshot: if std::env::var_os("EXRAY_UCI_DIR").is_none() {
                fs::read("/etc/config/exray").ok()
            } else {
                None
            },
            committed: false,
        }
    }
    pub fn commit(&mut self) -> Result<()> {
        if let Some(bytes) = self.snapshot.as_ref() {
            crate::atomic("/var/run/exray/last-good.uci", bytes)?;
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
            if let Ok(good) = fs::read("/var/run/exray/last-good.uci") {
                if &good != snapshot
                    && fs::read("/etc/config/exray").ok().as_ref() == Some(snapshot)
                    && crate::atomic("/etc/config/exray", &good).is_ok()
                {
                    crate::system::event("configuration_rolled_back");
                }
            }
        }
    }
}
