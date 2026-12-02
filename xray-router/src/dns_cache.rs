use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RData,
};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
struct Entry {
    message: Message,
    inserted: Instant,
    expires: Instant,
}
pub struct Cache {
    entries: Mutex<HashMap<Vec<u8>, Entry>>,
    capacity: usize,
}
impl Cache {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            capacity,
        }
    }
    pub fn status(&self, clear: bool) -> serde_json::Value {
        let Ok(mut entries) = self.entries.lock() else {
            return serde_json::json!({"success":false});
        };
        let now = Instant::now();
        entries.retain(|_, entry| entry.expires > now);
        let removed = if clear { entries.len() } else { 0 };
        if clear { entries.clear(); }
        serde_json::json!({
            "success":true, "entries":entries.len(), "capacity":self.capacity, "removed":removed,
            "queries":crate::dns::QUERIES.load(std::sync::atomic::Ordering::Relaxed),
            "hits":crate::dns::CACHE_HITS.load(std::sync::atomic::Ordering::Relaxed)
        })
    }

    pub fn key(packet: &[u8], path: usize) -> Vec<u8> {
        let mut key = if let Ok(mut request) = Message::from_vec(packet) {
            request.set_id(0);
            for query in request.queries_mut() {
                query.set_name(query.name().to_lowercase());
            }
            request.to_vec().unwrap_or_else(|_| packet.to_vec())
        } else {
            packet.to_vec()
        };
        if key.len() >= 2 {
            key[..2].fill(0);
        }
        key.extend_from_slice(&path.to_le_bytes());
        key
    }
    pub fn get(&self, key: &[u8], id: u16) -> Option<Message> {
        let mut entries = self.entries.lock().ok()?;
        let now = Instant::now();
        if entries.get(key)?.expires <= now {
            entries.remove(key);
            return None;
        }
        let entry = entries.get(key)?;
        let elapsed = now
            .duration_since(entry.inserted)
            .as_secs()
            .min(u32::MAX as u64) as u32;
        let mut message = entry.message.clone();
        message.set_id(id);
        for record in message.answers_mut() {
            record.set_ttl(record.ttl().saturating_sub(elapsed));
        }
        for record in message.name_servers_mut() {
            record.set_ttl(record.ttl().saturating_sub(elapsed));
        }
        // Additional records may include EDNS OPT; do not alter OPT flags as TTL.
        for record in message.additionals_mut() {
            record.set_ttl(record.ttl().saturating_sub(elapsed));
        }
        Some(message)
    }
    pub fn insert(&self, key: Vec<u8>, message: Message) {
        if self.capacity == 0 {
            return;
        }
        if message.truncated()
            || ![ResponseCode::NoError, ResponseCode::NXDomain].contains(&message.response_code())
        {
            return;
        }
        let ttl = if message.answers().is_empty() {
            message
                .name_servers()
                .iter()
                .filter_map(|record| match record.data() {
                    Some(RData::SOA(soa)) => Some(record.ttl().min(soa.minimum())),
                    _ => None,
                })
                .min()
        } else {
            message.answers().iter().map(|r| r.ttl()).min()
        };
        let Some(ttl) = ttl.filter(|t| *t > 0) else {
            return;
        };
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        let now = Instant::now();
        entries.retain(|_, entry| entry.expires > now);
        if entries.len() >= self.capacity {
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, e)| e.inserted)
                .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(
            key,
            Entry {
                message,
                inserted: now,
                expires: now + Duration::from_secs(ttl.min(86400) as u64),
            },
        );
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{rdata::A, Name, Record};
    #[test]
    fn cache_rewrites_id_and_separates_channels() {
        let mut m = Message::new();
        m.set_id(1).add_answer(Record::from_rdata(
            Name::from_ascii("test.").unwrap(),
            60,
            RData::A(A::new(1, 2, 3, 4)),
        ));
        let cache = Cache::new(1);
        let key = Cache::key(&[0, 1, 2, 3], 1);
        cache.insert(key.clone(), m);
        assert_eq!(cache.get(&key, 99).unwrap().id(), 99);
        assert!(cache.get(&Cache::key(&[0, 1, 2, 3], 2), 99).is_none());
    }
}
