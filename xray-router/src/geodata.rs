//! Wire fields verified against Xray-core 26.11.9 common/geodata/geodat.proto.
use crate::Result;

macro_rules! geodata_dir {
    () => { "/usr/share/xray-router/geodata" };
}

pub const DIRECTORY: &str = geodata_dir!();
const GEOIP: &str = concat!(geodata_dir!(), "/geoip.dat");
const GEOSITE: &str = concat!(geodata_dir!(), "/geosite.dat");
use prost::Message;
use serde_json::{json, Value};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Clone, PartialEq, Message)]
pub struct Domain {
    #[prost(int32, tag = "1")]
    pub kind: i32,
    #[prost(string, tag = "2")]
    pub value: String,
    #[prost(message, repeated, tag = "3")]
    pub attributes: Vec<Attribute>,
}
#[derive(Clone, PartialEq, Message)]
pub struct Attribute {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(bool, tag = "2")]
    pub enabled: bool,
    #[prost(int64, tag = "3")]
    pub number: i64,
}
#[derive(Clone, PartialEq, Message)]
pub struct Site {
    #[prost(string, tag = "1")]
    pub code: String,
    #[prost(message, repeated, tag = "2")]
    pub domains: Vec<Domain>,
}
#[derive(Clone, PartialEq, Message)]
pub struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    pub ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub prefix: u32,
}
#[derive(Clone, PartialEq, Message)]
pub struct GeoIp {
    #[prost(string, tag = "1")]
    pub code: String,
    #[prost(message, repeated, tag = "2")]
    pub cidrs: Vec<Cidr>,
    #[prost(bool, tag = "3")]
    pub reverse: bool,
}
// Walk top-level length-delimited records, decoding one country at a time.
fn varint(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let b = *bytes.get(*pos).ok_or("truncated protobuf")?;
        *pos += 1;
        if shift == 63 && b > 1 {
            return Err("protobuf varint overflow".into());
        }
        value |= u64::from(b & 127) << shift;
        if b & 128 == 0 {
            return Ok(value);
        }
    }
    Err("protobuf varint overflow".into())
}
struct Records {
    reader: std::io::BufReader<fs::File>,
}
impl Iterator for Records {
    type Item = Result<Vec<u8>>;
    fn next(&mut self) -> Option<Self::Item> {
        use std::io::Read;
        let mut tag = [0];
        match self.reader.read(&mut tag) {
            Ok(0) => return None,
            Ok(_) => {}
            Err(error) => return Some(Err(error.into())),
        }
        Some((|| {
            if tag[0] != 10 {
                return Err("unexpected GeoData field".into());
            }
            let mut encoded = vec![];
            for _ in 0..10 {
                let mut byte = [0];
                self.reader.read_exact(&mut byte)?;
                encoded.push(byte[0]);
                if byte[0] & 128 == 0 {
                    break;
                }
            }
            let size = usize::try_from(varint(&encoded, &mut 0)?)?;
            if size > 32 * 1024 * 1024 {
                return Err("GeoData record exceeds 32 MiB".into());
            }
            let mut record = vec![0; size];
            self.reader.read_exact(&mut record)?;
            Ok(record)
        })())
    }
}
fn entries(path: &str) -> Result<Records> {
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > 128 * 1024 * 1024 {
        return Err("GeoData exceeds size limit".into());
    }
    Ok(Records {
        reader: std::io::BufReader::new(file),
    })
}
pub fn sites(code: &str) -> Result<Vec<Domain>> {
    let (code, attr) = code
        .split_once('@')
        .map(|(c, a)| (c, Some(a)))
        .unwrap_or((code, None));
    for record in entries(GEOSITE)? {
        let site = Site::decode(record?.as_slice())?;
        if site.code.eq_ignore_ascii_case(code) {
            return Ok(site
                .domains
                .into_iter()
                .filter(|d| {
                    attr.is_none_or(|a| {
                        d.attributes
                            .iter()
                            .any(|attribute| attribute.key == a && attribute.enabled)
                    })
                })
                .collect());
        }
    }
    Err("GeoSite category not found".into())
}
pub fn ips(code: &str) -> Result<Vec<ipnet::IpNet>> {
    for record in entries(GEOIP)? {
        let geo = GeoIp::decode(record?.as_slice())?;
        if !geo.code.eq_ignore_ascii_case(code) {
            continue;
        }
        if geo.reverse {
            return Err("reverse GeoIP cannot be expanded to positive CIDRs".into());
        }
        return geo
            .cidrs
            .into_iter()
            .map(|cidr| {
                let ip = match cidr.ip.len() {
                    4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(cidr.ip.as_slice())?)),
                    16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(cidr.ip.as_slice())?)),
                    _ => return Err("invalid GeoIP address".into()),
                };
                Ok(ipnet::IpNet::new(ip, u8::try_from(cidr.prefix)?)?)
            })
            .collect();
    }
    Err("GeoIP category not found".into())
}
pub fn inspect() -> Result<Value> {
    let mut out = json!({});
    for (kind, path) in [
        ("geoip", GEOIP),
        ("geosite", GEOSITE),
    ] {
        let mut codes = vec![];
        if fs::metadata(path).is_ok() {
            for record in entries(path)? {
                let record = record?;
                if kind == "geoip" {
                    codes.push(GeoIp::decode(record.as_slice())?.code);
                } else {
                    codes.push(Site::decode(record.as_slice())?.code);
                }
            }
        }
        out[kind] = json!({"path":path,"categories":codes,"installed":fs::metadata(path).is_ok()});
    }
    Ok(out)
}
