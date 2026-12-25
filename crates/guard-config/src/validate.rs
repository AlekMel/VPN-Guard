// SPDX-License-Identifier: GPL-3.0-only
use super::{
    Draft, Error,
    ErrorKind::*,
    fail,
    schema::{Row, Value, read},
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

fn fields(r: &Row, p: &str, names: &str) -> Result<(), Error> {
    for k in r.keys() {
        if !names.split_whitespace().any(|n| k == n) {
            return fail(SchemaError, &format!("{p}{k}"));
        }
    }
    for k in names.split_whitespace() {
        if !r.contains_key(k) {
            return fail(SchemaError, &format!("{p}{k}"));
        }
    }
    Ok(())
}
fn text<'a>(r: &'a Row, p: &str, k: &str) -> Result<&'a str, Error> {
    match r.get(k) {
        Some(Value::Text(s)) if !s.is_empty() && s.trim() == s && !s.contains(['*', '?']) => Ok(s),
        _ => fail(SchemaError, &format!("{p}{k}")),
    }
}
fn constant(r: &Row, p: &str, k: &str, v: &str) -> Result<(), Error> {
    if text(r, p, k)? != v {
        return fail(Unsupported, &format!("{p}{k}"));
    }
    Ok(())
}
fn id(r: &Row, p: &str) -> Result<String, Error> {
    let s = text(r, p, "id")?;
    if s.len() > 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return fail(SchemaError, &format!("{p}id"));
    }
    Ok(s.into())
}
fn enrollment(r: &Row, p: &str, keys: &str, out: &mut Vec<String>) -> Result<(), Error> {
    for k in keys.split_whitespace() {
        let s = text(r, p, k)?;
        if s == "enroll:" {
            return fail(SchemaError, &format!("{p}{k}"));
        }
        if s.starts_with("enroll:") {
            out.push(format!("{p}{k}"))
        }
    }
    Ok(())
}

/// Syntactic filter only. This does not establish approval or reachability.
pub fn endpoint_candidate(ip: IpAddr) -> bool {
    placeholder(ip) == Some(false)
}

// Conservative schema subset. Resolving a real token remains the provider's job.
fn decimal_sid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else {
        return false;
    };
    let mut count = 0;
    for part in rest.split('-') {
        count += 1;
        if count > 16
            || part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|c| c.is_ascii_digit())
            || part.parse::<u32>().is_err()
        {
            return false;
        }
    }
    count >= 2
}

fn reserved_component(s: &str) -> bool {
    let base = s
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON" | "NUL" | "AUX" | "PRN" | "CONIN$" | "CONOUT$"
    ) || base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"))
        .is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

// Only global unicast candidates. Documentation ranges are placeholders.
fn placeholder(ip: IpAddr) -> Option<bool> {
    match ip {
        IpAddr::V4(a) if a.is_documentation() => Some(true),
        IpAddr::V4(a) => {
            let [x, y, z, _] = a.octets();
            let special = matches!(
                (x, y, z),
                (0 | 10 | 127 | 224..=255, _, _)
                    | (100, 64..=127, _)
                    | (169, 254, _)
                    | (172, 16..=31, _)
                    | (192, 0, 0)
                    | (192, 88, 99)
                    | (192, 168, _)
                    | (198, 18 | 19, _)
            );
            (!special).then_some(false)
        }
        IpAddr::V6(a) => {
            let [x, y, ..] = a.segments();
            match (x, y) {
                (0x2001, 0xdb8) | (0x3fff, 0..=0xfff) => Some(true),
                (0x2001, 0..=0x1ff) | (0x2002, _) => None,
                (0x2000..=0x3fff, _) => Some(false),
                _ => None,
            }
        }
    }
}

pub fn parse(input: &[u8]) -> Result<Draft, Error> {
    let mut t = read(input)?;
    let mut missing = Vec::new();
    fields(
        &t.root,
        "",
        "schema_version revision direct_mode enforcement allow_direct_relay default_action unknown_owner vpn_down policy_fault children lan ipv6",
    )?;
    if t.root["schema_version"] != Value::Number(2) {
        return fail(Unsupported, "schema_version");
    }
    let Value::Number(revision @ 1..) = t.root["revision"] else {
        return fail(SchemaError, "revision");
    };
    if t.root["allow_direct_relay"] != Value::Off {
        return fail(Unsupported, "allow_direct_relay");
    }
    for (k, v) in [
        ("direct_mode", "native_socket"),
        ("enforcement", "persistent_deny"),
        ("default_action", "vpn_only"),
        ("unknown_owner", "block"),
        ("vpn_down", "block_vpn_only"),
        ("policy_fault", "block_all_external"),
        ("children", "independent"),
        ("lan", "deny"),
        ("ipv6", "enforce_or_block"),
    ] {
        constant(&t.root, "", k, v)?
    }
    fields(
        &t.vpn,
        "vpn.",
        "adapter core_identity approved_tun bootstrap_dns",
    )?;
    constant(&t.vpn, "vpn.", "adapter", "v2rayn")?;
    constant(&t.vpn, "vpn.", "bootstrap_dns", "disabled")?;
    enrollment(&t.vpn, "vpn.", "core_identity approved_tun", &mut missing)?;
    if t.endpoints.is_empty() {
        return fail(SchemaError, "vpn.endpoints");
    }
    let mut endpoints = BTreeMap::new();
    for (i, mut r) in t.endpoints.drain(..).enumerate() {
        let p = &format!("vpn.endpoints[{i}].");
        fields(&r, p, "address protocol port")?;
        let Ok(ip) = text(&r, p, "address")?.parse::<IpAddr>() else {
            return fail(SchemaError, &format!("{p}address"));
        };
        match placeholder(ip) {
            Some(true) => missing.push(format!("{p}address")),
            Some(false) => (),
            None => return fail(SchemaError, &format!("{p}address")),
        }
        r.insert("address".into(), Value::Text(ip.to_string()));
        let proto = text(&r, p, "protocol")?.to_owned();
        if !matches!(proto.as_str(), "tcp" | "udp") {
            return fail(Unsupported, &format!("{p}protocol"));
        }
        let Value::Number(port @ 1..=65535) = r["port"] else {
            return fail(SchemaError, &format!("{p}port"));
        };
        if endpoints.insert((ip, proto, port), r).is_some() {
            return fail(Conflict, p);
        }
    }
    let mut links = BTreeMap::new();
    for (i, r) in t.links.into_iter().enumerate() {
        let p = &format!("interfaces[{i}].");
        fields(&r, p, "id device network")?;
        enrollment(&r, p, "device network", &mut missing)?;
        if links.insert(id(&r, p)?, r).is_some() {
            return fail(Conflict, &format!("{p}id"));
        }
    }
    let mut apps = BTreeMap::new();
    let mut conditions = BTreeSet::new();
    for (i, mut r) in t.apps.into_iter().enumerate() {
        let p = &format!("apps[{i}].");
        let name = id(&r, p)?;
        if apps.contains_key(&name) {
            return fail(Conflict, &format!("{p}id"));
        }
        let image = text(&r, p, "image")?;
        let b = image.as_bytes();
        if !b[0].is_ascii_alphabetic()
            || b.get(1..3) != Some(b":\\")
            || !image.to_ascii_lowercase().ends_with(".exe")
            || image[3..].contains([':', '/', '"', '<', '>', '|', '%'])
            || image[3..]
                .split('\\')
                .any(|s| s.is_empty() || s.ends_with(['.', ' ']) || reserved_component(s))
            || image.to_ascii_lowercase().ends_with("\\.exe")
        {
            return fail(SchemaError, &format!("{p}image"));
        }
        if image.to_lowercase().starts_with("c:\\users\\example\\") {
            missing.push(format!("{p}image"))
        }
        let sid = text(&r, p, "user_sid")?;
        if !sid.starts_with("enroll:") && !decimal_sid(sid) {
            return fail(SchemaError, &format!("{p}user_sid"));
        }
        if !conditions.insert((image.to_lowercase(), sid.to_lowercase())) {
            return fail(Conflict, &format!("{p}action"));
        }
        enrollment(&r, p, "user_sid signer sha256", &mut missing)?;
        let digest = text(&r, p, "sha256")?;
        if !digest.starts_with("enroll:") {
            if digest.len() != 64
                || !digest.bytes().all(|b| b.is_ascii_hexdigit())
                || digest.bytes().all(|b| b == b'0')
            {
                return fail(SchemaError, &format!("{p}sha256"));
            }
            r.insert("sha256".into(), Value::Text(digest.to_ascii_lowercase()));
        }
        match text(&r, p, "action")? {
            "direct" => {
                fields(
                    &r,
                    p,
                    "id action image user_sid signer sha256 interfaces dns dns_profile on_identity_change on_vpn_down",
                )?;
                constant(&r, p, "dns", "verified_app_doh")?;
                constant(&r, p, "on_identity_change", "quarantine")?;
                enrollment(&r, p, "dns_profile", &mut missing)?;
                if !matches!(text(&r, p, "on_vpn_down")?, "keep_if_verified" | "block") {
                    return fail(Unsupported, &format!("{p}on_vpn_down"));
                }
                let mut unique = BTreeSet::new();
                if !matches!(&r["interfaces"],Value::List(v) if !v.is_empty()&&v.iter().all(|s|links.contains_key(s)&&unique.insert(s.clone())))
                {
                    return fail(SchemaError, &format!("{p}interfaces"));
                }
            }
            "block" | "vpn_only" => fields(&r, p, "id action image user_sid signer sha256")?,
            _ => return fail(Unsupported, &format!("{p}action")),
        }
        apps.insert(name, r);
    }
    Ok(Draft {
        revision,
        root: t.root,
        vpn: t.vpn,
        endpoints: endpoints.into_values().collect(),
        links,
        apps,
        missing,
    })
}
