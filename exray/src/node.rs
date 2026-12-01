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

fn parse_link(text: &str) -> Result<Value> {
    if let Some(encoded) = text.strip_prefix("vmess://") {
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
        }
        let mut outbound = json!({"protocol":"vmess","settings":{"vnext":[{"address":host,"port":port,
            "users":[{"id":id,"security":"auto","alterId":0}]}]},"streamSettings":stream});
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
        "trojan" => {
            json!({"protocol":"trojan","settings":{"servers":[{"address":host,"port":port,"password":password}]}})
        }
        _ => return Err("unsupported sharing URL".into()),
    };
    let network = q("type", "tcp");
    let mut stream = json!({"network":network});
    match network.as_str() {
        "tcp" => {}
        "ws" => {
            stream["wsSettings"] = json!({"path":q("path","/"),"headers":{"Host":q("host",host)}})
        }
        "grpc" => stream["grpcSettings"] = json!({"serviceName":q("serviceName","")}),
        "xhttp" => {
            stream["xhttpSettings"] =
                json!({"path":q("path","/"),"host":q("host",host),"mode":q("mode","auto")})
        }
        _ => return Err("unsupported sharing transport".into()),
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
                json!({"serverName":q("sni",host),"fingerprint":q("fp","chrome")})
        }
        "reality" => {
            stream["realitySettings"] = json!({"serverName":q("sni",host),
            "fingerprint":q("fp","chrome"),"publicKey":q("pbk",""),"shortId":q("sid",""),"spiderX":q("spx","")})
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
