//! nway_hshake.rs — the handshake proxy of an app's config.
//!
//! WHAT THIS DOES
//!
//! A config may carry one more field beside `aether`:
//!
//!     "hshake_proxy": "socks5://user:pass@host:port"      (or http://...)
//!
//! With it, the HTTP/3 handshake of the tunnel is made through that proxy and
//! the connection is then moved onto this line (the core's --handshake-via).
//! Cloudflare sees the handshake arrive from the proxy's country, so the exit
//! address is in that country. Only the handshake goes through the proxy: once
//! the connection has moved, the proxy carries nothing.
//!
//! RULES (the same ones the iOS build follows)
//!
//!   - socks5:// and http:// only. Anything else is ignored.
//!   - Only on a plain HTTP/3 MASQUE hop. On an HTTP/2 config the field is
//!     ignored and the connect goes ahead as it would without it.
//!   - The proxy is an extra, never a requirement. It is set aside ONLY when
//!     the proxy itself fails: its test below does not pass (no answer in
//!     PROBE_SECS, a refused login, no way out to the gateway), or a handshake
//!     through it has not moved onto this line within HANDSHAKE_SECS. The run
//!     then connects straight to the gateway, as if the field were not there.
//!   - Only on the run that carries no words of the module's own (the config
//!     "as written"). A ladder rung has a few seconds and names its own shape;
//!     the proxy is not tried there, so the ladder is the direct route.
//!
//! --upstream is not touched. Where one is set (Android: Xray's loopback
//! inbound), the proxy is reached THROUGH it, so nothing leaves around it.
//!
//! WHERE THE FIELD COMES FROM
//!
//!   - the encrypted config: nway.rs hands the opened JSON to remember().
//!     The address never leaves this process and is never logged.
//!   - a plaintext app: the launcher sets AETHER_HSHAKE_PROXY in the
//!     environment of the one run that should use it. It is taken out of the
//!     environment as soon as it is read, so a child (psiphon) never sees it.
//!
//! settle() then tests the proxy and, if it passes, turns the feature on. It
//! runs after the logger is up and before the core checks its settings.

use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::upstream::Upstream;

/// How long the proxy has to pass its test.
const PROBE_SECS: u64 = 5;
/// How long a handshake through the proxy may take before the run goes direct.
const HANDSHAKE_SECS: u64 = 15;
/// The gateway the test asks the proxy to reach when the config names none.
const PROBE_FALLBACK: &str = "162.159.199.2:443";

static CANDIDATE: Mutex<Option<String>> = Mutex::new(None);

fn hold(value: Option<String>) {
    *CANDIDATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
}

fn take() -> Option<String> {
    CANDIDATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

/// Called by nway.rs with the opened config. Keeps the field for settle().
/// Returns 1 when there was one to keep, for the "vars set" count.
pub fn remember(obj: &serde_json::Map<String, serde_json::Value>) -> usize {
    let raw = match obj.get("hshake_proxy") {
        Some(serde_json::Value::String(s)) => s.trim().to_string(),
        _ => String::new(),
    };
    if raw.is_empty() {
        return 0;
    }
    hold(Some(raw));
    1
}

/// True when the command line carries a tunnel shape of the module's own, which
/// every ladder rung does (`--protocol ...`) and the config "as written" does not.
fn ladder_rung() -> bool {
    std::env::args().any(|a| a == "--protocol" || a.starts_with("--protocol="))
}

fn usable_scheme(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    low.starts_with("socks5://") || low.starts_with("socks5h://") || low.starts_with("http://")
}

fn probe_target() -> SocketAddr {
    let fallback: SocketAddr = PROBE_FALLBACK.parse().expect("a static edge");
    match crate::settings::var("AETHER_PEER")
        .ok()
        .and_then(|peer| peer.trim().parse::<SocketAddr>().ok())
    {
        Some(SocketAddr::V4(v4)) => SocketAddr::new(IpAddr::V4(*v4.ip()), 443),
        _ => fallback,
    }
}

/// Tests the proxy the config named and, when it passes, turns the handshake
/// through it on for this run. Does nothing when no proxy was named.
pub async fn settle() {
    let from_env = std::env::var("AETHER_HSHAKE_PROXY")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    if from_env.is_some() {
        std::env::remove_var("AETHER_HSHAKE_PROXY");
    }
    let Some(raw) = take().or(from_env) else {
        return;
    };

    // A line that names its own helper keeps it; the field does not override it.
    if crate::settings::var("AETHER_HANDSHAKE_VIA").is_ok_and(|v| !v.trim().is_empty()) {
        return;
    }
    if ladder_rung() {
        log::debug!("[nway] the handshake proxy is not used on a ladder rung");
        return;
    }
    if !usable_scheme(&raw) {
        log::warn!("[-] [nway] the handshake proxy is not a socks5:// or http:// address; ignored");
        return;
    }
    let mut proxy = match Upstream::parse(&raw) {
        Ok(proxy) => proxy,
        Err(_) => {
            log::warn!("[-] [nway] the handshake proxy could not be read; ignored");
            return;
        }
    };

    // Only a plain HTTP/3 MASQUE hop can hand its handshake to a helper.
    let protocol = crate::settings::var("AETHER_PROTOCOL")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let plain_masque = protocol.is_empty() || protocol == "masque";
    let psiphon_off = crate::psiphon::mode() == crate::psiphon::Mode::Off
        || crate::psiphon::mode() == crate::psiphon::Mode::Chain;
    let tor_under = crate::tor::mode() == crate::tor::Mode::Reverse;
    if crate::masque_h2::enabled() || !plain_masque || !psiphon_off || tor_under {
        log::info!("[+] [nway] the handshake proxy is ignored on this connection (it needs a plain HTTP/3 hop)");
        return;
    }

    // The test: reach the gateway through the proxy, the way the handshake will.
    proxy.outer = crate::upstream::configured().map(Box::new);
    let target = probe_target();
    let began = Instant::now();
    let verdict =
        tokio::time::timeout(Duration::from_secs(PROBE_SECS), proxy.connect(target)).await;
    match verdict {
        Ok(Ok(stream)) => {
            drop(stream);
            crate::settings::set("AETHER_HANDSHAKE_VIA", &raw);
            crate::settings::set("AETHER_HANDSHAKE_PROXY_LIMIT", HANDSHAKE_SECS.to_string());
            log::info!(
                "[+] [nway] handshake proxy answered in {}ms; the handshake goes through it",
                began.elapsed().as_millis()
            );
        }
        Ok(Err(_)) => {
            log::warn!("[-] [nway] the handshake proxy did not pass its test (refused, or no way out); connecting without it");
        }
        Err(_) => {
            log::warn!("[-] [nway] the handshake proxy did not answer in {PROBE_SECS}s; connecting without it");
        }
    }
}
