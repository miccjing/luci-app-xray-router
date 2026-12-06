use crate::Result;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::{json, Value};
use std::collections::HashMap;
pub fn fingerprint(value:&Value) -> Result<String> {
    use sha2::{Sha256,Digest};
    let mut canonical=value.clone();
    canonical.as_object_mut().ok_or("invalid outbound")?.remove("tag");
    let digest=Sha256::digest(serde_json::to_vec(&canonical)?);
    Ok(digest[..16].iter().map(|b|format!("{b:02x}")).collect())
}
pub fn previous_share_ids(node: &Value) -> Result<Vec<String>> {
    let mut previous = node.clone();
    let mut ids = Vec::new();
    let mut changed = false;
    for (path, fields) in [
        ("/streamSettings", &["finalmask"][..]),
        ("/streamSettings/tlsSettings", &["alpn", "pinnedPeerCertSha256", "verifyPeerCertByName", "echConfigList"]),
        ("/streamSettings/grpcSettings", &["authority", "multiMode"]),
        ("/streamSettings/xhttpSettings", &["extra"]),
    ] {
        if let Some(object) = previous.pointer_mut(path).and_then(Value::as_object_mut) {
            for field in fields {
                changed |= object.remove(*field).is_some();
            }
        }
    }
    // The legacy Base64 VMess importer always used auto and omitted the fingerprint.
    if let Some(user) = previous.pointer_mut("/settings/vnext/0/users/0").and_then(Value::as_object_mut) {
        if previous_is_legacy_vmess(node) && user.get("security").is_some_and(|value| value != "auto") {
            user.insert("security".to_owned(), json!("auto"));
            changed = true;
        }
    }
    if previous_is_legacy_vmess(node) {
        changed |= previous.pointer_mut("/streamSettings/tlsSettings").and_then(Value::as_object_mut)
            .is_some_and(|tls| tls.remove("fingerprint").is_some());
    }
    if changed {
        ids.push(fingerprint(&previous)?);
    }
    if previous.pointer_mut("/streamSettings/realitySettings").and_then(Value::as_object_mut)
        .is_some_and(|settings| settings.remove("mldsa65Verify").is_some())
    {
        ids.push(fingerprint(&previous)?);
    }
    Ok(ids)
}

fn previous_is_legacy_vmess(node: &Value) -> bool {
    node["protocol"] == "vmess" && node["settings"]["vnext"][0]["users"][0].get("alterId").is_some()
}

pub fn supported(protocol: &str) -> bool {
    [
        "vless",
        "vmess",
        "trojan",
        "shadowsocks",
        "socks",
        "http",
        "wireguard",
        "hysteria",
        "masque",
    ]
    .contains(&protocol)
}

pub fn decode(text: &str) -> Result<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    Ok(STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))?)
}
fn unescape(text: &str) -> Result<String> {
    Ok(percent_encoding::percent_decode_str(text)
        .decode_utf8()?
        .into_owned())
}
pub fn share(text: &str) -> Result<Value> {
    let (link, fragment) = text.split_once('#').unwrap_or((text, ""));
    let mut outbound = parse_link(link)?;
    if !fragment.is_empty() {
        let label = percent_encoding::percent_decode_str(fragment).decode_utf8_lossy();
        if !label.trim().is_empty() {
            outbound["tag"] = json!(label.trim());
        }
    }
    Ok(outbound)
}

fn copy_tls_parameters(tls: &mut Value, get: impl Fn(&str) -> Option<String>) {
    for (parameter, key) in [("pcs", "pinnedPeerCertSha256"), ("vcn", "verifyPeerCertByName"), ("ech", "echConfigList")] {
        if let Some(value) = get(parameter).filter(|value| !value.is_empty()) {
            tls[key] = json!(value);
        }
    }
    if let Some(alpn) = get("alpn").filter(|value| !value.is_empty()) {
        tls["alpn"] = json!(alpn.split(',').map(str::trim).collect::<Vec<_>>());
    }
}

fn json_object_parameter(value: &str, field: &str) -> Result<Value> {
    match serde_json::from_str::<Value>(value) {
        Ok(value) if value.is_object() => Ok(value),
        _ => Err(format!("{field} must be a JSON object").into()),
    }
}

fn parse_link(text: &str) -> Result<Value> {
    if let Some(encoded) = text.strip_prefix("vmess://").filter(|value| !value.contains('@')) {
        let v: Value = serde_json::from_slice(&decode(encoded)?)?;
        let port: u16 = v["port"]
            .as_u64()
            .map(|n| n.to_string())
            .or_else(|| v["port"].as_str().map(str::to_owned))
            .ok_or("VMess port missing")?
            .parse()?;
        let host = v["add"].as_str().ok_or("VMess address missing")?;
        let id = v["id"].as_str().ok_or("VMess id missing")?;
        let network = v["net"].as_str().unwrap_or("tcp");
        let mut stream = json!({"network":network});
        match network {
            "tcp" => {}
            "ws" => {
                stream["wsSettings"] = json!({"path":v["path"].as_str().unwrap_or("/"),
                "headers":{"Host":v["host"].as_str().unwrap_or(host)}})
            }
            "grpc" => {
                stream["grpcSettings"] = json!({"serviceName":v["path"].as_str().unwrap_or("")})
            }
            _ => return Err("unsupported VMess transport".into()),
        }
        if v["tls"] == "tls" {
            stream["security"] = json!("tls");
            stream["tlsSettings"] = json!({"serverName":v["sni"].as_str().unwrap_or(host)});
            if let Some(fingerprint) = v["fp"].as_str().filter(|value| !value.is_empty()) {
                stream["tlsSettings"]["fingerprint"] = json!(fingerprint);
            }
            copy_tls_parameters(&mut stream["tlsSettings"], |key| v[key].as_str().map(str::to_owned));
        }
        let alter_id = v["aid"].as_u64().or_else(|| v["aid"].as_str().and_then(|value| value.parse().ok()));
        if alter_id.is_some_and(|value| value != 0) {
            return Err("legacy VMess alterId is unsupported".into());
        }
        let cipher = v["scy"].as_str().filter(|value| !value.is_empty()).unwrap_or("auto");
        let mut outbound = json!({"protocol":"vmess","settings":{"vnext":[{"address":host,"port":port,
            "users":[{"id":id,"security":cipher,"alterId":0}]}]},"streamSettings":stream});
        if let Some(label) = v["ps"].as_str().map(str::trim).filter(|label| !label.is_empty()) {
            outbound["tag"] = json!(label);
        }
        return Ok(outbound);
    }
    if let Some(encoded) = text.strip_prefix("ss://") {
        if text.contains("plugin=") {
            return Err("SIP003 plugins require separate transport configuration".into());
        }
        let content = encoded.split('#').next().unwrap_or("");
        let content = content.split('?').next().unwrap_or("");
        let decoded;
        let content = if content.contains('@') {
            content
        } else {
            decoded = String::from_utf8(decode(content)?)?;
            &decoded
        };
        let (auth, server) = content.rsplit_once('@').ok_or("invalid Shadowsocks link")?;
        let auth = if auth.contains(':') {
            unescape(auth)?
        } else {
            String::from_utf8(decode(auth)?)?
        };
        let (method, password) = auth
            .split_once(':')
            .ok_or("invalid Shadowsocks credentials")?;
        let url = reqwest::Url::parse(&format!("socks://{server}"))?;
        let host = url
            .host_str()
            .ok_or("missing server")?
            .trim_matches(['[', ']']);
        return Ok(json!({"protocol":"shadowsocks","settings":{"servers":[{
            "address":host,"port":url.port().ok_or("missing port")?,"method":method,"password":password}]}}));
    }
    let url = reqwest::Url::parse(text)?;
    let host = url
        .host_str()
        .ok_or("missing server")?
        .trim_matches(['[', ']']);
    let port = url.port().ok_or("missing server port")?;
    if port == 0 {
        return Err("invalid server port".into());
    }
    let args: HashMap<String, String> = url.query_pairs().into_owned().collect();
    let q = |key: &str, default: &str| args.get(key).cloned().unwrap_or_else(|| default.into());
    let user = unescape(url.username())?;
    let password = if let Some(password) = url.password() {
        format!("{user}:{}", unescape(password)?)
    } else {
        user.clone()
    };
    let mut outbound = match url.scheme() {
        "vless" => json!({"protocol":"vless","settings":{"vnext":[{"address":host,"port":port,
            "users":[{"id":user,"encryption":q("encryption","none"),"flow":q("flow","")}]}]}}),
        "vmess" => json!({"protocol":"vmess","settings":{"vnext":[{"address":host,"port":port,
            "users":[{"id":user,"security":q("encryption","auto")}]}]}}),
        "trojan" => {
            json!({"protocol":"trojan","settings":{"servers":[{"address":host,"port":port,"password":password}]}})
        }
        _ => return Err("unsupported sharing URL".into()),
    };
    let network = q("type", "tcp");
    let mut stream = json!({"network":network});
    match network.as_str() {
        "tcp" | "raw" => {}
        "ws" | "websocket" => {
            stream["wsSettings"] = json!({"path":q("path","/"),"headers":{"Host":q("host",host)}})
        }
        "grpc" => {
            let mut grpc = json!({"serviceName":q("serviceName","")});
            match q("mode", "gun").as_str() {
                "gun" => {}
                "multi" => grpc["multiMode"] = json!(true),
                _ => return Err("unsupported gRPC sharing mode".into()),
            }
            if let Some(authority) = args.get("authority").filter(|value| !value.is_empty()) {
                grpc["authority"] = json!(authority);
            }
            stream["grpcSettings"] = grpc;
        }
        "httpupgrade" => {
            stream["httpupgradeSettings"] = json!({"path":q("path","/"),"host":q("host",host)});
        }
        "kcp" | "mkcp" => {
            let mut kcp = json!({});
            for key in ["mtu", "tti"] {
                if let Some(value) = args.get(key) {
                    kcp[key] = json!(value.parse::<u32>().map_err(|_| format!("invalid mKCP {key}"))?);
                }
            }
            stream["kcpSettings"] = kcp;
        }
        "xhttp" | "splithttp" => {
            let mut xhttp = json!({"path":q("path","/"),"host":q("host",host),"mode":q("mode","auto")});
            if let Some(extra) = args.get("extra").filter(|value| !value.is_empty()) {
                xhttp["extra"] = json_object_parameter(extra, "XHTTP extra")?;
            }
            stream["xhttpSettings"] = xhttp;
        }
        _ => return Err("unsupported sharing transport".into()),
    }
    if let Some(mask) = args.get("fm").filter(|value| !value.is_empty()) {
        stream["finalmask"] = json_object_parameter(mask, "FinalMask")?;
    }
    let security = q(
        "security",
        if url.scheme() == "trojan" {
            "tls"
        } else {
            "none"
        },
    );
    stream["security"] = json!(security);
    match security.as_str() {
        "none" => {}
        "tls" => {
            stream["tlsSettings"] =
                json!({"serverName":q("sni",host),"fingerprint":q("fp","chrome")});
            copy_tls_parameters(&mut stream["tlsSettings"], |key| args.get(key).cloned());
        }
        "reality" => {
            stream["realitySettings"] = json!({"serverName":q("sni",host),
            "fingerprint":q("fp","chrome"),"publicKey":q("pbk",""),"shortId":q("sid",""),"spiderX":q("spx","")});
            if let Some(verify) = args.get("pqv").filter(|value| !value.is_empty()) {
                stream["realitySettings"]["mldsa65Verify"] = json!(verify);
            }
        }
        _ => return Err("unsupported TLS security".into()),
    }
    outbound["streamSettings"] = stream;
    Ok(outbound)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reality_links_preserve_post_quantum_verification() {
        let key = URL_SAFE_NO_PAD.encode([2; 1952]);
        for (scheme, user) in [("vless", "abc"), ("trojan", "secret")] {
            let url = format!("{scheme}://{user}@example.com:443?security=reality&pqv={key}");
            let node = share(&url).unwrap();
            assert_eq!(node["streamSettings"]["realitySettings"]["mldsa65Verify"], key);
            let url = format!("{scheme}://{user}@example.com:443?security=reality&pqv=");
            let node = share(&url).unwrap();
            assert!(node["streamSettings"]["realitySettings"].get("mldsa65Verify").is_none());
            let current = share(&format!("{url}{key}")).unwrap();
            assert_eq!(previous_share_ids(&current).unwrap(), vec![fingerprint(&node).unwrap()]);
        }
    }

    #[test]
    fn share_parameters_preserve_security_and_transport() {
        let base = "vless://abc@example.com:443";
        let node = share(&format!("{base}?security=tls&alpn=h2%2Chttp%2F1.1&pcs=pin&vcn=proxy.example&type=grpc&serviceName=svc&authority=edge.example&mode=multi")).unwrap();
        let stream = &node["streamSettings"];
        assert_eq!(stream["tlsSettings"]["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(stream["tlsSettings"]["pinnedPeerCertSha256"], "pin");
        assert_eq!(stream["tlsSettings"]["verifyPeerCertByName"], "proxy.example");
        assert_eq!(stream["grpcSettings"]["authority"], "edge.example");
        assert_eq!(stream["grpcSettings"]["multiMode"], true);
        let previous = share(&format!("{base}?security=tls&type=grpc&serviceName=svc")).unwrap();
        assert!(previous_share_ids(&node).unwrap().contains(&fingerprint(&previous).unwrap()));

        let node = share(&format!("{base}?security=tls&type=xhttp&extra=%7B%22noSSEHeader%22%3Atrue%7D&fm=%7B%7D")).unwrap();
        assert_eq!(node["streamSettings"]["xhttpSettings"]["extra"]["noSSEHeader"], true);
        assert_eq!(node["streamSettings"]["finalmask"], json!({}));
        assert!(share(&format!("{base}?type=xhttp&extra=%5B%5D")).is_err());
        let node = share(&format!("{base}?type=kcp&mtu=1280&tti=30")).unwrap();
        assert_eq!(node["streamSettings"]["kcpSettings"], json!({"mtu":1280,"tti":30}));
        let node = share(&format!("{base}?type=httpupgrade&path=%2Fproxy")).unwrap();
        assert_eq!(node["streamSettings"]["httpupgradeSettings"]["path"], "/proxy");

        let node = share("vmess://abc@example.com:443?encryption=chacha20-poly1305&security=tls").unwrap();
        assert_eq!(node["settings"]["vnext"][0]["users"][0]["security"], "chacha20-poly1305");
        let legacy = STANDARD.encode(json!({"add":"example.com","port":443,"id":"abc",
            "tls":"tls","fp":"firefox","alpn":"h2","scy":"aes-128-gcm"}).to_string());
        let node = share(&format!("vmess://{legacy}")).unwrap();
        assert_eq!(node["streamSettings"]["tlsSettings"]["fingerprint"], "firefox");
        assert_eq!(node["settings"]["vnext"][0]["users"][0]["security"], "aes-128-gcm");
    }

    #[test]
    fn links_preserve_transport_and_credentials() {
        let v = share("vless://abc@example.com:443?security=reality&type=grpc&sni=test.example&pbk=KEY&sid=01&serviceName=hello").unwrap();
        assert_eq!(v["streamSettings"]["grpcSettings"]["serviceName"], "hello");
        assert_eq!(v["streamSettings"]["realitySettings"]["publicKey"], "KEY");
        let v = share("trojan://p%40ss@example.com:443?sni=test.example").unwrap();
        assert_eq!(v["settings"]["servers"][0]["password"], "p@ss");
        let v = share("ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388").unwrap();
        assert_eq!(v["settings"]["servers"][0]["method"], "aes-128-gcm");
        assert!(share("vless://abc@example.com:443?type=unknown").is_err());
    }
}
