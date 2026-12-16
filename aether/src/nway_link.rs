//! The aether:// vocabulary of the 2.5.2 core, kept apart from nway.rs.
//!
//! nway::parse_link translates a link one parameter at a time and sets only
//! what the link names. The link format means more than that: a parameter
//! that is absent still has a value, and four parameters arrived with the
//! 2.5.x core that parse_link has never heard of. This file is that
//! difference and nothing else, and it is the same difference the Java side
//! carries in AetherLinkArgs - one written from the other, so a link means the
//! same thing whether it arrives in the clear or encrypted.
//!
//! Two calls from nway::apply_aether: prepare() before parse_link runs,
//! complete() after it. prepare() takes the parameters this file owns out of
//! the link, so parse_link never sees them; complete() returns what the line
//! is still missing, as command-line words for cli::parse_args - the core's
//! own parser decides which setting each one becomes.
//!
//! std only, on purpose: it can be compiled and tested on its own.

/// The server name a masque-carried link uses when it names none.
pub const MASQUE_SNI: &str = "www.chess.com";
const AUTO: &str = "auto";
const DEFAULT_SCAN: &str = "balanced";
const DEFAULT_IP: &str = "v4";
const DEFAULT_FINGERPRINT: &str = "chrome";
const ECH_DNS: &str = "udp://1.1.1.1";
const ECH_DOMAIN: &str = "cloudflare-ech.com";
const OPENERS: [&str; 3] = ["stun", "quic-v2", "off"];
const NAT64_COUNTRIES: [&str; 4] = ["NL", "GB", "FI", "US"];
const PSIPHON_SETTINGS: [&str; 5] = [
    "AETHER_PSIPHON_MODE",
    "AETHER_PSIPHON_CDN_IPS",
    "AETHER_PSIPHON_CDN_SNI",
    "AETHER_PSIPHON_CDN_SETS",
    "AETHER_PSIPHON_REGION",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Masque,
    Wg,
    /// wireguard inside wireguard: link value "gool".
    GoolClassic,
    Mim,
    /// wireguard inside masque: link value "wg-over-masque".
    WgOverMasque,
}

/// What prepare() set aside for complete().
#[derive(Debug, Clone)]
pub struct Plan {
    pub kind: Kind,
    sni: Option<String>,
    fingerprint: Option<String>,
    opener: Option<String>,
    handshake_via: Option<String>,
    nat64: Option<String>,
    tactics: Option<String>,
}

impl Plan {
    fn over_masque(&self) -> bool {
        matches!(self.kind, Kind::Masque | Kind::Mim | Kind::WgOverMasque)
    }
}

/// The arguments of a fingerprint; None when the name is unknown.
pub fn fingerprint_args(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "chrome" => &[
            "--tls-ciphers",
            "ALL:!aPSK:!ECDSA+SHA1:!3DES",
            "--tls-groups",
            "X25519MLKEM768:X25519:P-256:P-384",
            "--tls-sigalgs",
            "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
            "--tls-cert-compression",
            "brotli",
            "--tls-alps",
            "new",
            "--tls-trust-anchors",
            "44947.2.1:44947.2.6:44947.2.13:44947.2.14:44947.2.15:44947.2.18:44947.2.19:44947.2.20:52580.200109.1.7:52580.200109.1.8:52580.200109.1.9:52580.200109.1.10:52580.200109.1.11:52580.200109.1.12:52580.200109.1.13:52580.200109.1.18:52580.200109.1.19:11129.9.1:11129.9.4:11129.9.5:11129.9.6:11129.9.7:11129.9.8:11129.9.10:11129.9.11:11129.9.12:11129.9.13:11129.9.15",
            "--tls-server-padding",
            "6000",
            "--enable-grease-sigalgs",
            "--enable-ech-grease",
        ],
        "chrome-120" => &[
            "--tls-ciphers",
            "ALL:!aPSK:!ECDSA+SHA1:!3DES",
            "--tls-groups",
            "X25519:P-256:P-384",
            "--tls-sigalgs",
            "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
            "--tls-cert-compression",
            "brotli",
            "--tls-alps",
            "old",
            "--enable-ech-grease",
        ],
        "firefox" => &[
            "--tls-ciphers",
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
            "--tls13-ciphers",
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
            "--tls-groups",
            "X25519MLKEM768:X25519:P-256:P-384:P-521",
            "--tls-key-shares",
            "X25519MLKEM768:X25519:P-256",
            "--tls-sigalgs",
            "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_sha1:rsa_pkcs1_sha1",
            "--tls-cert-compression",
            "zlib:brotli:zstd",
            "--disable-grease",
            "--enable-ech-grease",
            "--disable-session-ticket",
            "--disable-extension-permutation",
        ],
        "semi-python" => &[
            "--tls-ciphers",
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256",
            "--tls13-ciphers",
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
            "--tls-groups",
            "X25519MLKEM768:X25519:P-256:P-384:P-521",
            "--tls-sigalgs",
            "mldsa65:mldsa87:mldsa44:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512",
            "--disable-grease",
            "--disable-ocsp-stapling",
            "--disable-sct",
            "--disable-extension-permutation",
        ],
        "go" => &[
            "--tls-ciphers",
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA",
            "--tls-groups",
            "X25519MLKEM768:X25519:P-256:P-384:P-521",
            "--tls-sigalgs",
            "mldsa44:mldsa65:mldsa87:rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512",
            "--disable-grease",
            "--disable-session-ticket",
            "--disable-extension-permutation",
        ],
        _ => return None,
    })
}

/// Runs before parse_link. Returns the link without the parameters this file
/// owns and with its protocol settled, and the plan for complete().
///
///   (none)      wg. The link format's default is wireguard, not the core's
///               own default of masque.
///   gool        wireguard inside wireguard, the classic one, which
///               parse_link already knows as "gool-classic".
pub fn prepare(link: &str) -> (String, Plan) {
    let mut plan = Plan {
        kind: Kind::Wg,
        sni: None,
        fingerprint: None,
        opener: None,
        handshake_via: None,
        nat64: None,
        tactics: None,
    };
    let (body, remark) = match link.find('#') {
        Some(h) => (&link[..h], &link[h..]),
        None => (link, ""),
    };
    let (head, query) = match body.find('?') {
        Some(q) => (&body[..q], &body[q + 1..]),
        None => (body, ""),
    };
    let mut kept: Vec<String> = Vec::new();
    let mut proto = String::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.find('=') {
            Some(eq) => (&pair[..eq], &pair[eq + 1..]),
            None => (pair, ""),
        };
        let key = decode(k).trim().to_lowercase();
        let value = decode(v);
        match key.as_str() {
            "sni" => plan.sni = Some(value),
            "fingerprint" => plan.fingerprint = Some(value),
            "opener" => plan.opener = Some(value),
            "handshake_via" => plan.handshake_via = Some(value),
            "nat64" => plan.nat64 = Some(value),
            "psiphon_tactics" => plan.tactics = Some(value),
            "protocol" => proto = value.trim().to_lowercase(),
            _ => kept.push(pair.to_string()),
        }
    }
    let brand = ["w", "arp"].concat();
    let written = match proto.as_str() {
        "" => {
            plan.kind = Kind::Wg;
            "wg".to_string()
        }
        "gool" | "gool-classic" => {
            plan.kind = Kind::GoolClassic;
            "gool-classic".to_string()
        }
        "wg-over-masque" => {
            plan.kind = Kind::WgOverMasque;
            proto.clone()
        }
        "mim" => {
            plan.kind = Kind::Mim;
            proto.clone()
        }
        "masque" => {
            plan.kind = Kind::Masque;
            proto.clone()
        }
        "wireguard" => "wg".to_string(),
        p if p == brand => "wg".to_string(),
        // "wg", or a word parse_link is about to refuse by name.
        _ => proto.clone(),
    };
    kept.insert(0, format!("protocol={written}"));
    (format!("{head}?{}{remark}", kept.join("&")), plan)
}

fn has(pairs: &[(String, String)], key: &str) -> bool {
    pairs.iter().any(|(k, _)| k == key)
}

fn value<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn remove(pairs: &mut Vec<(String, String)>, key: &str) -> bool {
    let before = pairs.len();
    pairs.retain(|(k, _)| k != key);
    pairs.len() != before
}

fn blank(v: &Option<String>) -> bool {
    v.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true)
}

fn lower(v: &Option<String>) -> String {
    v.as_deref().unwrap_or("").trim().to_lowercase()
}

/// Runs after parse_link and finishes the line. `pairs` is what parse_link
/// produced; settings that describe nothing on this profile are taken out of
/// it. Returns the words still to be handed to cli::parse_args, or the reason
/// the whole link is refused.
pub fn complete(plan: &Plan, pairs: &mut Vec<(String, String)>) -> Result<Vec<String>, String> {
    let mut args: Vec<String> = Vec::new();
    let mut add = |words: &[&str]| args.extend(words.iter().map(|w| w.to_string()));

    let position = value(pairs, "AETHER_PSIPHON").unwrap_or("").to_string();
    let only = position == "only";
    let reverse = position == "reverse";
    let psiphon_on = only || reverse || position == "chain";
    let over_masque = plan.over_masque();
    // The MASQUE hop runs over TCP when it is asked to, and also when a
    // reverse carrier sits under it, which forces it.
    let over_tcp = over_masque && (value(pairs, "AETHER_MASQUE_HTTP2") == Some("1") || reverse);

    if !only {
        if !has(pairs, "AETHER_SCAN") {
            add(&["--scan", DEFAULT_SCAN]);
        }
        if !has(pairs, "AETHER_IP") {
            add(&["--ip", DEFAULT_IP]);
        }
    }

    // --- the server name ------------------------------------------------------
    if over_masque && !only {
        let sni = if blank(&plan.sni) {
            MASQUE_SNI.to_string()
        } else {
            let raw = plan.sni.as_deref().unwrap_or("");
            masque_sni_of(raw).ok_or_else(|| {
                format!("sni={raw} is not a server name, a comma list of them, or auto")
            })?
        };
        add(&["--masque-sni", &sni]);
    }

    // --- ech, with the resolver and the name it asks --------------------------
    if over_masque && !only && has(pairs, "AETHER_ECH") {
        if !has(pairs, "AETHER_ECH_DNS") {
            add(&["--ech-dns", ECH_DNS]);
        }
        if !has(pairs, "AETHER_ECH_DOMAIN") {
            add(&["--ech-domain", ECH_DOMAIN]);
        }
    }

    // --- the ClientHello -------------------------------------------------------
    if over_masque && !only {
        let name = if blank(&plan.fingerprint) {
            DEFAULT_FINGERPRINT.to_string()
        } else {
            lower(&plan.fingerprint)
        };
        let row = fingerprint_args(&name)
            .or_else(|| fingerprint_args(DEFAULT_FINGERPRINT))
            .unwrap_or(&[]);
        add(row);
    }

    // --- what precedes the HTTP/3 handshake ------------------------------------
    if !blank(&plan.opener) {
        let v = lower(&plan.opener);
        if v != AUTO && OPENERS.contains(&v.as_str()) && over_masque && !over_tcp && !only {
            add(&["--opener", &v]);
        }
    }

    // --- the handshake made abroad ---------------------------------------------
    let mut helper = false;
    if !blank(&plan.handshake_via) {
        if let Some(via) = handshake_region_of(plan.handshake_via.as_deref().unwrap_or("")) {
            if over_masque && !over_tcp && !only {
                add(&["--handshake-via", &via]);
                helper = true;
            }
        }
    }

    // --- the two-hop endpoints ---------------------------------------------------
    if plan.kind == Kind::WgOverMasque && !only {
        let raw = plan.nat64.as_deref().unwrap_or("");
        let spec = nat64_of(raw).ok_or_else(|| {
            format!("nat64={raw} is not auto, off, a list from NL, GB, FI, US, or /96 prefixes")
        })?;
        if !spec.is_empty() {
            add(&["--nat64", &spec]);
        }
    }
    if plan.kind == Kind::GoolClassic && !only {
        // parse_link records the classic mode alone; said as the flag, the
        // core's parser names the protocol with it.
        add(&["--gool-classic"]);
    }
    if !only {
        if plan.kind == Kind::GoolClassic
            && !has(pairs, "AETHER_WIW_OUTER_PEER")
            && !has(pairs, "AETHER_WIW_INNER_PEER")
        {
            add(&["--wiw-scan"]);
        }
        if plan.kind == Kind::Mim
            && !has(pairs, "AETHER_MIM_OUTER_PEER")
            && !has(pairs, "AETHER_MIM_INNER_PEER")
        {
            add(&["--mim-scan"]);
        }
    }

    // --- psiphon's own settings ---------------------------------------------------
    //
    // They describe a psiphon that runs. One runs when the profile puts it
    // somewhere, and also when the handshake is made abroad: the helper there
    // is a psiphon.
    if !blank(&plan.tactics) {
        if let Some(t) = tactics_of(plan.tactics.as_deref().unwrap_or("")) {
            if !t.is_empty() && (psiphon_on || helper) {
                add(&["--psiphon-tactics", t]);
            }
        }
    }
    if !psiphon_on && !helper {
        for key in PSIPHON_SETTINGS {
            remove(pairs, key);
        }
    }
    if helper && !psiphon_on {
        remove(pairs, "AETHER_PSIPHON_REGION");
    }
    if value(pairs, "AETHER_PSIPHON_MODE") == Some("direct") {
        remove(pairs, "AETHER_PSIPHON_CDN_IPS");
        remove(pairs, "AETHER_PSIPHON_CDN_SNI");
        remove(pairs, "AETHER_PSIPHON_CDN_SETS");
    }
    if !has(pairs, "AETHER_PSIPHON_CDN_IPS") {
        remove(pairs, "AETHER_PSIPHON_CDN_SNI");
    }
    Ok(args)
}

/// An sni as the core takes it: "auto", one name, or a comma list.
pub fn masque_sni_of(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case(AUTO) {
        return Some(AUTO.to_string());
    }
    let mut seen: Vec<String> = Vec::new();
    let mut out: Vec<String> = Vec::new();
    for part in s.split(',') {
        let name = part.trim();
        if name.is_empty() || name.eq_ignore_ascii_case(AUTO) || !is_server_name(name) {
            return None;
        }
        let key = strip_dot(name).to_string();
        if !seen.contains(&key) {
            seen.push(key);
            out.push(name.to_string());
        }
    }
    Some(out.join(","))
}

fn strip_dot(s: &str) -> &str {
    let t = s.trim();
    t.strip_suffix('.').unwrap_or(t)
}

fn is_server_name(raw: &str) -> bool {
    let s = strip_dot(raw);
    if s.is_empty() || s.len() > 253 || s.ends_with('.') || is_ip_literal(s) {
        return false;
    }
    s.split('.').all(is_label)
}

fn is_label(l: &str) -> bool {
    let b = l.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    b.iter().enumerate().all(|(i, c)| {
        c.is_ascii_alphanumeric() || *c == b'_' || (*c == b'-' && i > 0 && i < b.len() - 1)
    })
}

fn is_ip_literal(s: &str) -> bool {
    if s.contains(':') {
        return true;
    }
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|c| c.is_ascii_digit()))
}

/// A two-letter region in capitals, or None.
pub fn handshake_region_of(raw: &str) -> Option<String> {
    let s = raw.trim().to_uppercase();
    (s.len() == 2 && s.bytes().all(|c| c.is_ascii_uppercase())).then_some(s)
}

/// "" for auto (no flag), "off", a comma list of known countries or of /96
/// prefixes - or None when it is none of those.
pub fn nat64_of(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case(AUTO) {
        return Some(String::new());
    }
    if s.eq_ignore_ascii_case("off") {
        return Some("off".to_string());
    }
    let mut out: Vec<String> = Vec::new();
    for part in s.split(',') {
        let v = part.trim();
        let item = match handshake_region_of(v) {
            Some(region) => {
                if !NAT64_COUNTRIES.contains(&region.as_str()) {
                    return None;
                }
                region
            }
            None => {
                if !is_nat64_prefix(v) {
                    return None;
                }
                v.to_string()
            }
        };
        if !out.contains(&item) {
            out.push(item);
        }
    }
    Some(out.join(","))
}

fn is_nat64_prefix(v: &str) -> bool {
    let mut addr = v;
    if let Some(slash) = v.find('/') {
        if v[slash + 1..].trim() != "96" {
            return false;
        }
        addr = v[..slash].trim();
    }
    let addr = addr
        .strip_prefix('[')
        .and_then(|a| a.strip_suffix(']'))
        .unwrap_or(addr);
    !addr.is_empty()
        && addr.contains(':')
        && addr
            .bytes()
            .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
}

/// "1", "0", "" for auto - or None when the word is none of the three.
pub fn tactics_of(raw: &str) -> Option<&'static str> {
    match raw.trim().to_lowercase().as_str() {
        "" | "auto" => Some(""),
        "on" => Some("1"),
        "off" => Some("0"),
        _ => None,
    }
}

fn decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    // What nway::parse_link makes of the prepared link, reduced to the
    // settings complete() looks at.
    fn pairs_of(link: &str) -> Vec<(String, String)> {
        let q = link
            .split('?')
            .nth(1)
            .unwrap_or("")
            .split('#')
            .next()
            .unwrap_or("");
        let mut out = Vec::new();
        for pair in q.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = decode(v);
            let key = match k {
                "scan" => "AETHER_SCAN",
                "ip" => "AETHER_IP",
                "ech" => "AETHER_ECH",
                "psiphon" => "AETHER_PSIPHON",
                "psiphon_mode" => "AETHER_PSIPHON_MODE",
                "cdn_ips" => "AETHER_PSIPHON_CDN_IPS",
                "cdn_sni" => "AETHER_PSIPHON_CDN_SNI",
                "cdn_sets" => "AETHER_PSIPHON_CDN_SETS",
                "region" => "AETHER_PSIPHON_REGION",
                "outer" => "AETHER_WIW_OUTER_PEER",
                "transport" if v == "h2" => {
                    out.push(("AETHER_MASQUE_HTTP2".to_string(), "1".to_string()));
                    continue;
                }
                _ => continue,
            };
            if !(k == "psiphon" && v == "off") {
                out.push((key.to_string(), v));
            }
        }
        out
    }

    fn line(link: &str) -> Result<(String, Vec<(String, String)>), String> {
        let (rewritten, plan) = prepare(link);
        let mut pairs = pairs_of(&rewritten);
        let args = complete(&plan, &mut pairs)?;
        Ok((format!(" {} ", args.join(" ")), pairs))
    }

    fn has_words(link: &str, words: &[&str]) {
        let (l, _) = line(link).unwrap();
        for w in words {
            assert!(l.contains(&format!(" {w} ")), "{link}: missing [{w}] in{l}");
        }
    }

    fn lacks(link: &str, words: &[&str]) {
        let (l, _) = line(link).unwrap();
        for w in words {
            assert!(
                !l.contains(&format!(" {w} ")),
                "{link}: should not carry [{w}] in{l}"
            );
        }
    }

    #[test]
    fn protocol_is_settled_before_the_old_parser_looks() {
        assert_eq!(prepare("aether://").0, "aether://?protocol=wg");
        assert_eq!(
            prepare("aether://1.2.3.4:443?scan=turbo#x").0,
            "aether://1.2.3.4:443?protocol=wg&scan=turbo#x"
        );
        assert_eq!(
            prepare("aether://?protocol=gool&sni=a.com").0,
            "aether://?protocol=gool-classic"
        );
        assert_eq!(
            prepare("aether://?protocol=wg-over-masque&nat64=NL").0,
            "aether://?protocol=wg-over-masque"
        );
        assert_eq!(prepare("aether://?protocol=masque&fingerprint=firefox&opener=stun&handshake_via=de&psiphon_tactics=on&ip=v4").0, "aether://?protocol=masque&ip=v4");
        assert_eq!(
            prepare(&format!("aether://?protocol={}", ["w", "arp"].concat())).0,
            "aether://?protocol=wg"
        );
    }

    #[test]
    fn absent_values() {
        let chrome = fingerprint_args("chrome").unwrap().join(" ");
        has_words(
            "aether://?protocol=masque",
            &[
                "--scan balanced",
                "--ip v4",
                "--masque-sni www.chess.com",
                &chrome,
            ],
        );
        assert_eq!(line("aether://").unwrap().0, " --scan balanced --ip v4 ");
        lacks(
            "aether://?protocol=wg&sni=a.com&fingerprint=firefox",
            &["--masque-sni", "--tls-ciphers"],
        );
        lacks(
            "aether://?protocol=masque&scan=turbo&ip=v6",
            &["--scan", "--ip"],
        );
    }

    #[test]
    fn sni() {
        has_words("aether://?protocol=masque&sni=AUTO", &["--masque-sni auto"]);
        has_words(
            "aether://?protocol=masque&sni=a.com,%20b.org,a.com",
            &["--masque-sni a.com,b.org"],
        );
        assert!(line("aether://?protocol=masque&sni=1.2.3.4").is_err());
        assert!(line("aether://?protocol=masque&sni=a.com,auto").is_err());
        assert!(line("aether://?protocol=masque&sni=a%20b.com").is_err());
    }

    #[test]
    fn protocols_and_hops() {
        has_words("aether://?protocol=gool", &["--gool-classic", "--wiw-scan"]);
        has_words(
            "aether://?protocol=gool&outer=1.1.1.1:2408",
            &["--gool-classic"],
        );
        lacks("aether://?protocol=gool", &["--masque-sni"]);
        lacks(
            "aether://?protocol=gool&outer=1.1.1.1:2408",
            &["--wiw-scan"],
        );
        has_words(
            "aether://?protocol=wg-over-masque&nat64=nl,GB",
            &["--nat64 NL,GB", "--masque-sni www.chess.com"],
        );
        has_words(
            "aether://?protocol=wg-over-masque&nat64=64:ff9b::/96",
            &["--nat64 64:ff9b::/96"],
        );
        has_words(
            "aether://?protocol=wg-over-masque&nat64=off",
            &["--nat64 off"],
        );
        lacks("aether://?protocol=wg-over-masque&nat64=auto", &["--nat64"]);
        assert!(line("aether://?protocol=wg-over-masque&nat64=DE").is_err());
        lacks("aether://?protocol=masque&nat64=NL", &["--nat64"]);
        has_words(
            "aether://?protocol=mim",
            &["--mim-scan", "--masque-sni www.chess.com"],
        );
    }

    #[test]
    fn opener_and_handshake_via() {
        has_words(
            "aether://?protocol=masque&opener=quic-v2",
            &["--opener quic-v2"],
        );
        lacks("aether://?protocol=masque&opener=auto", &["--opener"]);
        lacks(
            "aether://?protocol=masque&transport=h2&opener=stun",
            &["--opener"],
        );
        lacks("aether://?protocol=wg&opener=stun", &["--opener"]);
        lacks(
            "aether://?protocol=masque&psiphon=reverse&opener=stun",
            &["--opener"],
        );
        has_words(
            "aether://?protocol=masque&handshake_via=de",
            &["--handshake-via DE"],
        );
        lacks(
            "aether://?protocol=masque&transport=h2&handshake_via=DE",
            &["--handshake-via"],
        );
        lacks(
            "aether://?protocol=masque&handshake_via=germany",
            &["--handshake-via"],
        );
        lacks(
            "aether://?protocol=masque&psiphon=only&handshake_via=DE",
            &["--handshake-via"],
        );
    }

    #[test]
    fn psiphon_settings() {
        has_words(
            "aether://?protocol=masque&psiphon=chain&psiphon_tactics=on",
            &["--psiphon-tactics 1"],
        );
        has_words(
            "aether://?protocol=masque&handshake_via=DE&psiphon_tactics=off",
            &["--psiphon-tactics 0"],
        );
        lacks(
            "aether://?protocol=masque&psiphon_tactics=on",
            &["--psiphon-tactics"],
        );
        let (_, p) =
            line("aether://?protocol=masque&handshake_via=DE&region=NL&psiphon_mode=cdn").unwrap();
        assert!(!has(&p, "AETHER_PSIPHON_REGION") && has(&p, "AETHER_PSIPHON_MODE"));
        let (_, p) =
            line("aether://?protocol=masque&psiphon_mode=cdn&cdn_sets=fastly&region=NL").unwrap();
        assert!(p.iter().all(|(k, _)| !k.starts_with("AETHER_PSIPHON")));
        let (_, p) = line("aether://?protocol=masque&psiphon=chain&psiphon_mode=direct&cdn_sets=fastly&cdn_ips=1.1.1.1").unwrap();
        assert!(!has(&p, "AETHER_PSIPHON_CDN_SETS") && !has(&p, "AETHER_PSIPHON_CDN_IPS"));
        let (_, p) = line("aether://?protocol=masque&psiphon=chain&cdn_sni=a.com").unwrap();
        assert!(!has(&p, "AETHER_PSIPHON_CDN_SNI"));
    }

    #[test]
    fn fingerprints() {
        for n in ["chrome", "chrome-120", "firefox", "semi-python", "go"] {
            let want = fingerprint_args(n).unwrap().join(" ");
            has_words(
                &format!("aether://?protocol=masque&fingerprint={n}"),
                &[&want],
            );
        }
        let chrome = fingerprint_args("chrome").unwrap().join(" ");
        has_words("aether://?protocol=masque&fingerprint=safari", &[&chrome]);
        has_words(
            "aether://?protocol=masque&ech=1",
            &["--ech-dns udp://1.1.1.1", "--ech-domain cloudflare-ech.com"],
        );
    }
}
