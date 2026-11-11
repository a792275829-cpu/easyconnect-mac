//! Whitelisted resource metadata. Never serialize the full portal configuration:
//! it also contains session blobs, password-derived SSO fields and user details.

use std::collections::BTreeMap;

fn entities(value: &str) -> String {
    let mut result = String::new();
    let mut rest = value;
    while let Some(start) = rest.find('&') {
        result.push_str(&rest[..start]);
        let tail = &rest[start + 1..];
        if let Some(end) = tail.find(';') {
            let entity = &tail[..end];
            let scalar = if let Some(hex) = entity.strip_prefix("#x") {
                u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
            } else if let Some(decimal) = entity.strip_prefix('#') {
                decimal.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                match entity { "amp" => Some('&'), "lt" => Some('<'), "gt" => Some('>'), "quot" => Some('"'), "apos" => Some('\''), _ => None }
            };
            if let Some(c) = scalar { result.push(c); rest = &tail[end + 1..]; continue; }
        }
        result.push('&'); rest = tail;
    }
    result.push_str(rest); result
}

fn attributes(mut tag: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    while let Some(equal) = tag.find('=') {
        let key = tag[..equal].split_whitespace().last().unwrap_or("");
        let tail = tag[equal + 1..].trim_start();
        let Some(quote) = tail.chars().next().filter(|c| *c == '\'' || *c == '"') else { break };
        let tail = &tail[1..];
        let Some(end) = tail.find(quote) else { break };
        values.insert(key.to_string(), entities(&tail[..end]));
        tag = &tail[end + 1..];
    }
    values
}

fn tags<'a>(xml: &'a str, name: &'a str) -> impl Iterator<Item = BTreeMap<String, String>> + 'a {
    let prefix = format!("<{name}");
    xml.match_indices('<').filter_map(move |(offset, _)| {
        let tail = &xml[offset..];
        let rest = tail.strip_prefix(&prefix)?;
        if !rest.starts_with(char::is_whitespace) { return None; }
        let end = rest.find('>')?;
        Some(attributes(&rest[..end]))
    })
}

fn quoted(value: &str) -> String {
    let mut json = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => json.push_str("\\\""), '\\' => json.push_str("\\\\"), '\n' => json.push_str("\\n"),
            '\r' => json.push_str("\\r"), '\t' => json.push_str("\\t"),
            c if c < ' ' => json.push_str(&format!("\\u{:04x}", c as u32)), c => json.push(c),
        }
    }
    json.push('"'); json
}

pub fn resource_snapshot(xml: &str) -> String {
    let resources: Vec<String> = tags(xml, "Rc").filter(|item| {
        item.get("attr").map(String::as_str) == Some("0")
            && item.get("authorization").map(String::as_str) == Some("1")
    }).map(|item| {
        let fields = [("id", "id"), ("name", "name"), ("host", "host"), ("port", "port"),
                      ("service", "svc"), ("group", "rc_grp_id")];
        let data: Vec<String> = fields.iter().map(|(out, key)|
            format!("{}:{}", quoted(out), quoted(item.get(*key).map(String::as_str).unwrap_or("")))).collect();
        format!("{{{}}}", data.join(","))
    }).collect();
    let groups: Vec<String> = tags(xml, "Group").map(|group| format!("{{\"id\":{},\"name\":{}}}",
        quoted(group.get("id").map(String::as_str).unwrap_or("")),
        quoted(group.get("name").map(String::as_str).unwrap_or("")))).collect();
    format!("{{\"resources\":[{}],\"groups\":[{}]}}", resources.join(","), groups.join(","))
}

// MARK: - 路由推导

/// 把一段连续 IPv4 区间拆成最小 CIDR 集合(`192.168.1.1~192.168.1.254` → 若干 /25../32)。
fn summarize(start: u32, end: u32) -> Vec<(u32, u8)> {
    let mut out = Vec::new();
    let mut current = start;
    while current <= end {
        // 当前地址的对齐上限(能覆盖 2^align 个地址)与剩余区间取小
        let align = if current == 0 { 32 } else { current.trailing_zeros().min(31) };
        let remaining = end as u64 - current as u64 + 1;
        let mut bits = 0u32;
        while bits < align && (1u64 << (bits + 1)) <= remaining {
            bits += 1;
        }
        out.push((current, (32 - bits) as u8));
        let step = 1u64 << bits;
        match (current as u64).checked_add(step) {
            Some(next) if next <= end as u64 => current = next as u32,
            _ => break,
        }
    }
    out
}

fn parse_dotted(text: &str) -> Option<u32> {
    let mut value = 0u32;
    let mut parts = 0;
    for part in text.trim().split('.') {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let octet: u32 = part.parse().ok()?;
        if octet > 255 {
            return None;
        }
        value = (value << 8) | octet;
        parts += 1;
    }
    (parts == 4).then_some(value)
}

fn dotted(value: u32) -> String {
    format!("{}.{}.{}.{}", value >> 24, (value >> 16) & 255, (value >> 8) & 255, value & 255)
}

// 公网 DNS 不应被仅用于企业资源的隧道接管。私网、共享地址空间和本地地址保留。
fn is_public_dns(ip: u32) -> bool {
    let addr = std::net::Ipv4Addr::from(ip);
    let [a, b, _, _] = addr.octets();
    !(addr.is_private() || addr.is_loopback() || addr.is_link_local()
        || addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast()
        || a == 0 || a >= 240 || (a == 100 && (64..=127).contains(&b)))
}

/// 企业资源与内网 DNS 走隧道；公网 DNS 保持原有网络路径。
/// 显式业务资源即使与 DNS 地址相同仍保留，仅略过 DNS 专用资源。
pub fn route_list(xml: &str) -> Vec<String> {
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let public_dns: Vec<u32> = tags(xml, "Dns")
        .filter_map(|mut dns| dns.remove("dnsserver"))
        .flat_map(|servers| servers.split(';')
            .filter_map(|server| parse_dotted(server.trim())).collect::<Vec<_>>())
        .filter(|ip| is_public_dns(*ip))
        .collect();

    for item in tags(xml, "Rc") {
        let Some(host) = item.get("host") else { continue };
        for token in host.split(';') {
            let token = token.trim();
            let dns_only = item.get("port").map(|port| {
                let port = port.trim();
                port == "53" || port == "53~53"
            }).unwrap_or(false);
            if dns_only && parse_dotted(token).map(|ip| public_dns.contains(&ip)).unwrap_or(false) {
                continue;
            }
            if token.contains("://") || token.contains('/') {
                continue; // URL 形式, 由 IPv4 分支以外的方式解析
            }
            match token.split_once('~') {
                Some((a, b)) => {
                    if let (Some(start), Some(end)) = (parse_dotted(a), parse_dotted(b)) {
                        if start <= end {
                            ranges.push((start, end));
                        }
                    }
                }
                None => {
                    if let Some(single) = parse_dotted(token) {
                        ranges.push((single, single));
                    }
                }
            }
        }
    }

    // 内网 DNS 需要隧道；公网 DNS 保持直连，避免影响系统和其他代理。
    for dns in tags(xml, "Dns") {
        if let Some(servers) = dns.get("dnsserver") {
            for server in servers.split(';') {
                if let Some(ip) = parse_dotted(server.trim()) {
                    if !is_public_dns(ip) { ranges.push((ip, ip)); }
                }
            }
        }
        if let Some(data) = dns.get("data") {
            for entry in data.split(';') {
                if let Some(ip) = entry.rsplit(':').next().and_then(parse_dotted) {
                    ranges.push((ip, ip));
                }
            }
        }
    }

    let mut routes: Vec<String> = Vec::new();
    for (start, end) in ranges {
        for (network, prefix) in summarize(start, end) {
            let cidr = format!("{}/{}", dotted(network), prefix);
            if !routes.contains(&cidr) {
                routes.push(cidr);
            }
        }
    }
    routes.sort_by_key(|cidr| {
        let (addr, prefix) = cidr.split_once('/').unwrap_or((cidr.as_str(), "32"));
        (parse_dotted(addr).unwrap_or(0), prefix.parse::<u8>().unwrap_or(32))
    });
    routes
}

/// 门户下发的域名 → IP 覆盖表(`<Dns data="...">`), 官方客户端用它绕过公网解析。
pub fn dns_overrides(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for dns in tags(xml, "Dns") {
        let Some(data) = dns.get("data") else { continue };
        for entry in data.split(';') {
            let mut fields = entry.split(':');
            let (Some(_rc), Some(domain), Some(ip)) = (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if domain.is_empty() || parse_dotted(ip).is_none() {
                continue;
            }
            out.push((domain.to_string(), ip.to_string()));
        }
    }
    out
}

/// A merge fragment: prepend rules, merge hosts and DNS lists into the active profile.
pub fn clash_fragment(xml: &str) -> String {
    let valid = |domain: &str| domain.contains('.') && domain.len() <= 253
        && domain.split('.').all(|label| !label.is_empty() && label.len() <= 63
            && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    let mappings: BTreeMap<String, String> = dns_overrides(xml).into_iter()
        .filter(|(domain, _)| valid(domain)).collect();
    let mut domains = std::collections::BTreeSet::new();
    domains.extend(mappings.keys().cloned());
    for item in tags(xml, "Rc").filter(|i| i.get("attr").map(String::as_str) == Some("0")
        && i.get("authorization").map(String::as_str) == Some("1")) {
        for host in item.get("host").into_iter().flat_map(|h| h.split(';')) {
            if valid(host) && parse_dotted(host).is_none() { domains.insert(host.to_string()); }
        }
    }
    let rules: Vec<_> = domains.iter().map(|d| format!("  - DOMAIN,{d},DIRECT"))
        .chain(route_list(xml).iter().map(|r| format!("  - IP-CIDR,{r},DIRECT,no-resolve"))).collect();
    let mut out = String::from("# Merge fragment: prepend rules; do not replace the whole profile.\n");
    out.push_str(&if rules.is_empty() { "rules: []\n".to_string() } else { format!("rules:\n{}\n", rules.join("\n")) });
    if !mappings.is_empty() {
        out.push_str("hosts:\n");
        for (domain, ip) in mappings { out.push_str(&format!("  '{domain}': '{ip}'\n")); }
    }
    if !domains.is_empty() {
        out.push_str("dns:\n  use-hosts: true\n  use-system-hosts: true\n  fake-ip-filter-mode: blacklist\n  fake-ip-filter:\n");
        for domain in domains { out.push_str(&format!("    - '{domain}'\n")); }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clash_export_is_scoped_and_does_not_expose_session_fields() {
        let xml = r#"<Dns data="1:git.example:10.0.0.8;2:bad,name:10.0.0.9" session="secret"/>
            <Rc attr="0" authorization="1" host="app.example"/>
            <Rc attr="0" authorization="0" host="denied.example"/>"#;
        let text = clash_fragment(xml);
        assert!(text.contains("DOMAIN,git.example,DIRECT"));
        assert!(text.contains("DOMAIN,app.example,DIRECT"));
        assert!(text.contains("'git.example': '10.0.0.8'"));
        for denied in ["secret", "bad,name", "denied.example"] { assert!(!text.contains(denied)); }
    }
    #[test]
    fn range_summarizes_to_expected_cidrs() {
        let start = parse_dotted("192.168.1.1").unwrap();
        let end = parse_dotted("192.168.1.254").unwrap();
        let cidrs: Vec<String> = summarize(start, end)
            .into_iter()
            .map(|(net, p)| format!("{}/{}", dotted(net), p))
            .collect();
        assert_eq!(
            cidrs,
            vec![
                "192.168.1.1/32", "192.168.1.2/31", "192.168.1.4/30", "192.168.1.8/29",
                "192.168.1.16/28", "192.168.1.32/27", "192.168.1.64/26", "192.168.1.128/26",
                "192.168.1.192/27", "192.168.1.224/28", "192.168.1.240/29", "192.168.1.248/30",
                "192.168.1.252/31", "192.168.1.254/32",
            ]
        );
        assert_eq!(summarize(start, start).len(), 1);
        // 跨 /24 的区间(门户实际形态)与原版路由条数一致
        let span = summarize(parse_dotted("192.168.100.1").unwrap(), parse_dotted("192.168.103.254").unwrap());
        assert_eq!(span.len(), 18);
        assert_eq!(summarize(0, u32::MAX).len(), 1);
    }

    #[test]
    fn routes_cover_l3vpn_ranges_and_dns() {
        let xml = r#"<Resource xmlns="x"><Rcs>
            <Rc id="2" svc="Other" host="192.168.110.1~192.168.110.254;10.10.0.1~10.10.4.254;60.209.95.148" port="1~65535"/>
            <Rc id="61" svc="HTTP" host="http://git.example:8070" port="8070~8070"/>
            <Rc id="-98" svc="" host="223.6.6.6" port="53~53"/>
        </Rcs><Dns dnsserver="223.5.5.5;223.6.6.6" data="61:git.example:172.18.83.102;155:pmos.example:117.191.93.39"/></Resource>"#;
        let routes = route_list(xml);
        assert!(routes.contains(&"192.168.110.1/32".to_string()));
        assert!(routes.contains(&"60.209.95.148/32".to_string()));
        assert!(!routes.contains(&"223.5.5.5/32".to_string()));
        assert!(routes.contains(&"172.18.83.102/32".to_string()));
        assert!(routes.contains(&"117.191.93.39/32".to_string()));
        // URL 与域名不应被当作地址
        assert!(!routes.iter().any(|r| r.contains("example")));
        // 公网 DNS 同时出现在 DNS 专用资源与 dnsserver 时也不接管。
        assert!(!routes.contains(&"223.6.6.6/32".to_string()));
    }

    #[test]
    fn internal_dns_and_explicit_business_resources_are_preserved() {
        let xml = r#"<Resource>
            <Rc host="10.2.3.4" port="53~53"/>
            <Rc host="223.6.6.6" port="443~443"/>
            <Dns dnsserver="10.2.3.4;172.16.0.2;192.168.1.2;100.64.0.2;223.6.6.6;223.5.5.5"/>
        </Resource>"#;
        let routes = route_list(xml);
        for ip in ["10.2.3.4", "172.16.0.2", "192.168.1.2", "100.64.0.2", "223.6.6.6"] {
            assert!(routes.contains(&format!("{ip}/32")), "missing {ip}");
        }
        assert!(!routes.contains(&"223.5.5.5/32".to_string()));
    }

    #[test]
    fn dns_overrides_parse() {
        let xml = r#"<Dns dnsserver="223.5.5.5" data="61:git.example:172.18.83.102;bad"/>"#;
        let map = dns_overrides(xml);
        assert_eq!(map, vec![("git.example".to_string(), "172.18.83.102".to_string())]);
    }

    #[test]
    fn route_list_tolerates_garbage() {
        assert!(route_list("not xml").is_empty());
        assert!(route_list("<Rc host=\"999.1.1.1;1.2.3\"/>").is_empty());
    }

    #[test]
    fn resources_are_whitelisted_authorized_and_json_escaped() {
        let xml = r#"<Resource><Rcs><Rc id="1" name="门户 &amp; &#x6D4B;&#35797;" host="https://example.test/?a=1&amp;b=2" port="443~443" svc="HTTPS" rc_grp_id="5" authorization="1" attr="0" pwd="SECRET"/><Rc id="2" name="hidden" attr="1" authorization="1"/><Rc id="3" name="forbidden" attr="0" authorization="0"/></Rcs><RcGroups><Group id="5" name="集团"/></RcGroups><Sso pwd="SECRET"/><UserName>PRIVATE</UserName></Resource>"#;
        let snapshot = resource_snapshot(xml);
        let parsed = crate::json::Json::parse(&snapshot).unwrap();
        assert!(!snapshot.contains("SECRET")); assert!(!snapshot.contains("PRIVATE"));
        assert!(!snapshot.contains("hidden")); assert!(!snapshot.contains("forbidden"));
        assert!(snapshot.contains("门户 & 测试")); assert!(snapshot.contains("?a=1&b=2"));
        assert!(parsed.get("resources").is_some()); assert!(parsed.get("groups").is_some());
        assert!(!snapshot.contains("Rcs"));
    }
    #[test]
    fn json_control_characters_and_single_quotes() {
        let xml = "<Rc id='a' name='quote &quot; slash \\ tab\tline\n' attr='0' authorization='1' />";
        let snapshot = resource_snapshot(xml);
        assert!(crate::json::Json::parse(&snapshot).is_ok());
        assert_eq!(resource_snapshot("bad input"), "{\"resources\":[],\"groups\":[]}");
    }
}
