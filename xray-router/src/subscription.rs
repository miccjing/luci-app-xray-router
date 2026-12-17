use crate::Result;
use serde_json::{json, Value};
use std::{collections::HashSet, fs::{self, File, OpenOptions}, os::unix::fs::OpenOptionsExt};

const LIMIT: usize = 2 * 1024 * 1024;
const CONFIG_DIR: &str = "/etc/xray-router";
const SNAPSHOT_DIR: &str = "/etc/xray-router/subscriptions";

fn save_snapshot(directory: &str, source: &str, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(directory)?;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    crate::atomic(&format!("{directory}/{source}.json"), bytes)
}
pub fn parse(bytes: &[u8]) -> Result<Vec<Value>> {
    if bytes.len() > LIMIT {
        return Err("subscription exceeds 2 MiB".into());
    }
    let text = std::str::from_utf8(bytes)?.trim();
    let decoded;
    let text = if text.starts_with('{') || text.starts_with('[') || text.contains("://") {
        text
    } else {
        decoded = crate::node::decode(text)?;
        std::str::from_utf8(&decoded)?.trim()
    };
    let mut nodes = Vec::new();
    if text.starts_with('{') || text.starts_with('[') {
        let value: Value = serde_json::from_str(text)?;
        for entry in value.as_array().cloned().unwrap_or_else(|| vec![value]) {
            if let Some(outbounds) = entry["outbounds"].as_array() {
                nodes.extend(outbounds.iter().cloned());
            } else {
                nodes.push(entry);
            }
        }
    } else {
        nodes.extend(text.lines().map(str::trim).filter_map(|line| crate::node::share(line).ok()));
    }
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for mut node in nodes {
        let protocol = node["protocol"].as_str().ok_or("missing protocol")?;
        if ["freedom", "blackhole", "dns"].contains(&protocol) {
            continue;
        }
        if !crate::node::supported(protocol)
            || !node["settings"].is_object()
            || node.get("proxySettings").is_some()
        {
            return Err("unsupported outbound in subscription".into());
        }
        let label=node["tag"].as_str().map(|s|s.chars().take(128).collect::<String>());
        node.as_object_mut()
            .ok_or("invalid outbound")?
            .remove("tag");
        if seen.insert(serde_json::to_string(&node)?) {
            if let Some(label)=label {node["tag"]=json!(label);}
            result.push(node);
        }
        if result.len() > 1024 {
            return Err("subscription exceeds 1024 nodes".into());
        }
    }
    if result.is_empty() {
        return Err("subscription contains no proxy nodes".into());
    }
    Ok(result)
}
pub fn subscriptions() -> Vec<String> {
    crate::uci_output(&["-q", "-X", "show", "xray-router"])
        .lines()
        .filter_map(|line| line.strip_prefix("xray-router.").and_then(|line| line.strip_suffix("=subscription")))
        .filter(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
        .map(str::to_owned)
        .collect()
}

fn update_lock() -> Result<File> {
    fs::create_dir_all(crate::RUN)?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(format!("{}/subscription.lock", crate::RUN))?;
    lock.try_lock().map_err(|error| format!("cannot lock subscription updates: {error}"))?;
    Ok(lock)
}

pub async fn update_selected(id: &str) -> Result<()> {
    if id.is_empty() {
        return update().await;
    }
    let _lock = update_lock()?;
    if !subscriptions().iter().any(|section| section == id) {
        return Err("unknown subscription".into());
    }
    update_source(&format!("subscription_{id}"), &crate::get(&format!("{id}.url"))).await
}

pub async fn update() -> Result<()> {
    let _lock = update_lock()?;
    let mut attempted = false;
    let mut failure = None;
    for id in subscriptions() {
        let url = crate::get(&format!("{id}.url"));
        if url.is_empty() { continue; }
        attempted = true;
        if let Err(error) = update_source(&format!("subscription_{id}"), &url).await { failure = Some(error.to_string()); }
    }
    if let Some(error) = failure { return Err(error.into()); }
    if !attempted { return Err("no subscription URL configured".into()); }
    Ok(())
}

// Pass the URL through stdin, never argv, and do not load the user's curlrc.
fn curl_download(url: &reqwest::Url) -> Result<Vec<u8>> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    let mut child = Command::new("/usr/bin/curl")
        .args(["-q", "--silent", "--globoff", "--proto", "=https",
            "--connect-timeout", "8", "--max-time", "25", "--max-filesize",
            &LIMIT.to_string(), "--user-agent", "v2rayNG", "--write-out",
            "%{http_code}", "--config", "-"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut bytes = Vec::new();
    let transfer = (|| -> std::io::Result<()> {
        let mut input = child.stdin.take().ok_or_else(|| std::io::Error::other("missing curl stdin"))?;
        writeln!(input, "url = {}", serde_json::to_string(url.as_str())?)?;
        drop(input);
        child.stdout.take().ok_or_else(|| std::io::Error::other("missing curl stdout"))?
            .take((LIMIT + 4) as u64).read_to_end(&mut bytes)?;
        Ok(())
    })();
    if transfer.is_err() || bytes.len() > LIMIT + 3 {
        let _ = child.kill();
    }
    let status = child.wait()?;
    transfer?;
    if status.code() == Some(63) || bytes.len() > LIMIT + 3 {
        return Err("subscription too large".into());
    }
    if status.code() == Some(60) {
        return Err("subscription certificate verification failed".into());
    }
    if !status.success() {
        return Err("error sending request".into());
    }
    split_response(bytes)
}

fn split_response(mut bytes: Vec<u8>) -> Result<Vec<u8>> {
    if bytes.len() < 3 {
        return Err("error sending request".into());
    }
    let code = bytes.split_off(bytes.len() - 3);
    match code.as_slice() {
        [b'2', _, _] => Ok(bytes),
        [b'5', _, _] => Err("HTTP status server error".into()),
        b"429" => Err("HTTP status client error 429".into()),
        [b'3', _, _] => Err("subscription redirect refused".into()),
        _ => Err("HTTP status client error".into()),
    }
}

async fn update_source(source: &str, url: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(url)?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("subscription requires HTTPS without URL credentials".into());
    }
    let bytes = tokio::task::spawn_blocking(move || {
        curl_download(&parsed).map_err(|error| error.to_string())
    }).await??;
    let nodes = parse(&bytes)?;
    validate(&nodes)?;
    // The previous snapshot survives any download or validation error.
    let bytes = serde_json::to_vec(&json!({"nodes":nodes}))?;
    if fs::read(format!("{SNAPSHOT_DIR}/{source}.json")).as_deref().ok() != Some(bytes.as_slice()) {
        save_snapshot(SNAPSHOT_DIR, source, &bytes)?;
    }
    println!("Subscription updated: {} nodes", nodes.len());
    Ok(())
}
pub fn validate(nodes: &[Value]) -> Result<()> {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        process::Stdio,
    };
    fs::create_dir_all("/var/run/xray-router")?;
    fs::set_permissions("/var/run/xray-router", fs::Permissions::from_mode(0o700))?;
    let path = format!("/var/run/xray-router/import-{}.json", std::process::id());
    let tagged: Vec<_> = nodes
        .iter()
        .enumerate()
        .map(|(n, node)| {
            let mut node = node.clone();
            node["tag"] = json!(format!("import_{n}"));
            node
        })
        .collect();
    crate::atomic(&path, &serde_json::to_vec(&json!({"outbounds":tagged}))?)?;
    let result = crate::xray_command()
        .args(["config", "check", "--config", &path])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = fs::remove_file(path);
    if !result?.success() {
        return Err("Xray rejected imported nodes; previous nodes retained".into());
    }
    Ok(())
}
pub fn import() -> Result<()> {
    use std::io::Read;
    let mut request = vec![];
    std::io::stdin()
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut request)?;
    if request.len() > LIMIT {
        return Err("import request too large".into());
    }
    let request: Value = serde_json::from_slice(&request)?;
    let nodes = parse(
        request["content"]
            .as_str()
            .ok_or("import content missing")?
            .as_bytes(),
    )?;
    validate(&nodes)?;
    save_snapshot(CONFIG_DIR, "imported", &serde_json::to_vec(&json!({"nodes":nodes}))?)?;
    println!("{{\"success\":true,\"count\":{}}}", nodes.len());
    Ok(())
}
pub fn migrate_snapshots() -> Result<()> {
    let _lock = update_lock()?;
    for id in subscriptions() {
        let source = format!("subscription_{id}");
        if std::path::Path::new(&format!("{SNAPSHOT_DIR}/{source}.json")).try_exists()? {
            continue;
        }
        match read_snapshot(&source) {
            Ok(bytes) => save_snapshot(SNAPSHOT_DIR, &source, &bytes)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub fn read_snapshot(source: &str) -> std::io::Result<Vec<u8>> {
    if source != "imported" {
        for directory in [SNAPSHOT_DIR.to_owned(), format!("{}/subscriptions", crate::RUN)] {
            match fs::read(format!("{directory}/{source}.json")) {
                Ok(bytes) => return Ok(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    fs::read(format!("{CONFIG_DIR}/{source}.json"))
}
pub fn list() -> Result<Value> {
    let mut entries=vec![];
    let excluded = crate::get("main.hidden_nodes");
    let excluded: HashSet<_> = excluded.split_whitespace().collect();
    let settings = crate::uci_output(&["-q", "show", "xray-router"]);
    let references: HashSet<_> = settings.lines().filter_map(|line| line.split_once('='))
        .flat_map(|(_, value)| value.trim_matches('\'').split_ascii_whitespace())
        .map(|value| value.trim_matches('\'').strip_prefix("node:").unwrap_or(value.trim_matches('\'')))
        .filter(|value| value.starts_with('@'))
        .collect();
    let mut sources = vec![("imported".to_owned(), "default".to_owned())];
    for id in subscriptions() {
        sources.push((format!("subscription_{id}"), crate::get(&format!("{id}.label"))));
    }
    for (source, group) in sources {
        let Ok(bytes) = read_snapshot(&source) else { continue; };
        let snapshot:Value=serde_json::from_slice(&bytes)?;
        if let Some(nodes)=snapshot["nodes"].as_array() {
            let ids = nodes.iter().map(crate::node::fingerprint).collect::<Result<Vec<_>>>()?;
            let previous = nodes.iter().map(crate::node::previous_share_ids)
                .collect::<Result<Vec<_>>>()?;
            for (index,node) in nodes.iter().take(1024).enumerate() {
                let server=node["settings"]["vnext"][0]["address"].as_str()
                    .or_else(||node["settings"]["servers"][0]["address"].as_str()).unwrap_or("");
                let mut id = format!("@{source}:hash_{}", ids[index]);
                for hash in &previous[index] {
                    let alias = format!("@{source}:hash_{hash}");
                    if !ids.contains(hash) && previous.iter().filter(|values| values.contains(hash)).count() == 1
                        && (references.contains(alias.as_str())
                            || !crate::get(&format!("{source}_hash_{hash}")).is_empty())
                    {
                        id = alias;
                        break;
                    }
                }
                if excluded.contains(id.as_str()) { continue; }
                entries.push(json!({"id":id,"source":source,"group":group,"index":index,
                    "protocol":node["protocol"].as_str().unwrap_or(""),"server":server.chars().take(32).collect::<String>(),
                    "label":node["tag"].as_str().unwrap_or("").chars().take(128).collect::<String>()}));
            }
        }
    }
    Ok(json!({"nodes":entries}))
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    #[test]
    fn curl_status_is_never_imported_as_content() {
        assert_eq!(split_response(b"node123200".to_vec()).unwrap(), b"node123");
        for response in ["", "00", "body301", "body401", "body429", "body500"] {
            assert!(split_response(response.as_bytes().to_vec()).is_err());
        }
    }
    #[test]
    fn json_base64_and_deduplication() {
        let raw = br#"[{"protocol":"socks","tag":"a","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},{"protocol":"socks","tag":"b","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}]"#;
        assert_eq!(parse(raw).unwrap().len(), 1);
        assert_eq!(parse(STANDARD.encode(raw).as_bytes()).unwrap().len(), 1);
        assert!(parse(b"[]").is_err());
        assert!(parse(b"bad").is_err());
    }
}
