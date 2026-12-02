//! SSRF-safe upstream endpoint URL validation and public-IP DNS pinning.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, anyhow, bail};
use reqwest::Url;

pub(super) fn sanitize_endpoint_for_display(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Ok(mut url) = Url::parse(trimmed) else {
        return String::new();
    };
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none_or(str::is_empty) {
        return String::new();
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

pub(super) fn parse_endpoint_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| anyhow!("invalid decision_model endpoint URL"))?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("invalid decision_model endpoint: expected http:// or https:// URL");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("invalid decision_model endpoint: embedded URL credentials are not allowed");
    }
    if url.query().is_some() || raw.contains('?') || url.fragment().is_some() || raw.contains('#') {
        bail!("invalid decision_model endpoint: query parameters and fragments are not allowed");
    }
    if url.host_str().is_none_or(str::is_empty) {
        bail!("invalid decision_model endpoint: host is required");
    }
    Ok(url)
}

pub(super) fn normalized_origin(raw: &str) -> Option<String> {
    let url = parse_endpoint_url(raw).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    let port = url.port_or_known_default()?;
    Some(format!("{}://{}:{}", url.scheme(), host, port))
}

pub(super) fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
    {
        return false;
    }
    let o = v4.octets();
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (Shared Address Space / CGNAT)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // 240.0.0.0/4 (reserved)
    if o[0] >= 240 {
        return false;
    }
    true
}

pub(super) fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let seg = v6.segments();
    // Only globally routable unicast (2000::/3), excluding documentation (2001:db8::/32),
    // Teredo (2001::/32), benchmarking (2001:2::/48), and ORCHID (2001:10::/28, 2001:20::/28).
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    if seg[0] == 0x2001
        && (seg[1] == 0x0db8
            || seg[1] == 0x0000
            || (seg[1] == 0x0002 && seg[2] == 0x0000)
            || (seg[1] & 0xfff0) == 0x0010
            || (seg[1] & 0xfff0) == 0x0020)
    {
        return false;
    }
    true
}

pub(super) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

pub(super) fn validate_cloud_endpoint_url(url: &Url) -> Result<()> {
    if url.scheme() != "https" {
        bail!(
            "cloud decision_model endpoint must use https:// (configure local http:// scorers directly on the host daemon)"
        );
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("cloud decision_model endpoint cannot contain query parameters or fragments");
    }
    let host_raw = url
        .host_str()
        .ok_or_else(|| anyhow!("cloud decision_model endpoint missing host"))?;
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localdomain")
        || host.ends_with(".home.arpa")
    {
        bail!("refusing cloud decision_model endpoint with local/internal host");
    }
    let ip_candidate = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>()
        && !is_public_ip(ip)
    {
        bail!("refusing cloud decision_model endpoint targeting non-public IP");
    }
    Ok(())
}

/// Custom DNS resolver for cloud-supplied endpoints: validates every resolved IP
/// address is globally routable right before connection, eliminating DNS-rebinding TOCTOU.
pub(super) struct PublicIpResolver;

impl reqwest::dns::Resolve for PublicIpResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no DNS addresses resolved for {host}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let mut public_addrs = Vec::with_capacity(addrs.len());
            for addr in addrs {
                if !is_public_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing cloud decision_model connection to non-public IP resolved for {host}"
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                public_addrs.push(addr);
            }
            let iter: reqwest::dns::Addrs = Box::new(public_addrs.into_iter());
            Ok(iter)
        })
    }
}
