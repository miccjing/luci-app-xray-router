use crate::{geodata, Result};
pub enum DomainPattern {
    Full(String),
    Suffix(String),
    Keyword(String),
    Dotless(String),
    Regex(regex::Regex),
}
impl DomainPattern {
    pub fn parse(text: &str) -> Result<Self> {
        if let Some(v) = text.strip_prefix("full:") {
            Ok(Self::Full(v.to_ascii_lowercase()))
        } else if let Some(v) = text.strip_prefix("keyword:") {
            Ok(Self::Keyword(v.to_ascii_lowercase()))
        } else if let Some(v) = text.strip_prefix("dotless:") {
            if v.contains('.') { return Err("dotless rule contains a dot".into()); }
            Ok(Self::Dotless(v.to_owned()))
        } else if let Some(v) = text.strip_prefix("regexp:") {
            Ok(Self::Regex(
                regex::RegexBuilder::new(v)
                    .size_limit(1024 * 1024)
                    .build()?,
            ))
        } else if !text.starts_with("domain:") {
            if text.contains(':') { return Err("unsupported DNS domain rule prefix".into()); }
            Ok(Self::Keyword(text.to_ascii_lowercase()))
        } else {
            Ok(Self::Suffix(
                text.trim_start_matches("domain:")
                    .trim_matches('.')
                    .to_ascii_lowercase(),
            ))
        }
    }
    pub fn matches(&self, domain: &str) -> bool {
        match self {
            Self::Full(v) => domain == v,
            Self::Suffix(v) => {
                domain == v || domain.strip_suffix(v).is_some_and(|s| s.ends_with('.'))
            }
            Self::Keyword(v) => domain.contains(v),
            Self::Dotless(v) => !domain.contains('.') && domain.contains(v),
            Self::Regex(v) => v.is_match(domain),
        }
    }
}
pub fn patterns(text: &str) -> Result<Vec<DomainPattern>> {
    let mut out = vec![];
    for token in text.split_whitespace() {
        if let Some(code) = token.strip_prefix("geosite:") {
            for d in geodata::sites(code)? {
                let prefix = match d.kind {
                    0 => "keyword:",
                    1 => "regexp:",
                    2 => "domain:",
                    3 => "full:",
                    _ => return Err("unknown GeoSite domain type".into()),
                };
                out.push(DomainPattern::parse(&format!("{prefix}{}", d.value))?);
            }
        } else {
            out.push(DomainPattern::parse(token)?);
        }
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plain_domain_matches_substrings() {
        assert!(DomainPattern::parse("example.com").unwrap().matches("notexample.com"));
    }
    #[test]
    fn suffix_does_not_match_unrelated_domain() {
        let p = DomainPattern::parse("domain:example.com").unwrap();
        assert!(p.matches("a.example.com"));
        assert!(!p.matches("notexample.com"));
        assert!(DomainPattern::parse("regexp:[").is_err());
    }
}
