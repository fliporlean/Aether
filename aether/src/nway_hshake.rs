//! nway_hshake.rs — the handshake proxy of an app's config.
//!
//! WHAT THIS DOES
//!
//! A config may carry one more field beside `aether`:
//!
//!     "hshake_proxy": "socks5://user:pass@host:port"      (or http://...)
//!     "hshake_wait_secs": "35"                             (optional)
//!
//! (added) hshake_wait_secs is the whole time the proxy gets on one run, the same
//! budget the iOS build reads: its test, and the handshake through it until the
//! connection has moved onto this line. Without it the old times stand (the test
//! PROBE_SECS, then DEFAULT_HANDSHAKE_SECS for the handshake).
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
//! THE HIDDEN RUNG
//!
//! When the run "as written" passed the proxy's test and still did not connect,
//! the launcher starts one more run with AETHER_HSHAKE_RUNG=1 in its
//! environment and no words of its own. That run is the config again, through
//! the proxy again, except that the config's gateway is put aside and the scan
//! chooses one. Without the proxy field the launcher never starts it.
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
// const HANDSHAKE_SECS: u64 = 20;
/// (changed) The same twenty seconds, now only when the config names no hshake_wait_secs.
const DEFAULT_HANDSHAKE_SECS: u64 = 20;
/// (added) The range a hshake_wait_secs from the config is held to.
const WAIT_MIN_SECS: u64 = 5;
const WAIT_MAX_SECS: u64 = 120;
/// The gateway the test asks the proxy to reach when the config names none.
const PROBE_FALLBACK: &str = "162.159.199.2:443";

static CANDIDATE: Mutex<Option<String>> = Mutex::new(None);
/// (added) hshake_wait_secs of the config, when it names one.
static WAIT: Mutex<Option<u64>> = Mutex::new(None);

/// (added) Reads "35", 35 or 35.0; anything else is not a wait.
fn wait_from(value: &serde_json::Value) -> Option<u64> {
    let secs = match value {
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok()?,
        serde_json::Value::Number(n) => n.as_f64()?,
        _ => return None,
    };
    if !secs.is_finite() || secs <= 0.0 {
        return None;
    }
    Some((secs.ceil() as u64).clamp(WAIT_MIN_SECS, WAIT_MAX_SECS))
}

fn take_wait() -> Option<u64> {
    WAIT.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

// ===== THE PROXY, ASKED MID-SESSION (added) =====
/// The proxy that passed its test, and the gateway the test asked it to reach. Kept so the
/// proxy can be asked again later; never logged.
static IN_USE: Mutex<Option<(String, SocketAddr)>> = Mutex::new(None);

/// Tries, and the time they have in all, once there is a network.
const ALIVE_TRIES: u32 = 3;
const ALIVE_SECS: u64 = 10;
/// How long to wait for a network before the proxy is asked regardless.
const NETWORK_WAIT_SECS: u64 = 60;

/// Is there a network at all? Asked around the proxy: a small plain request to a public
/// address, and one byte back. A byte, not a connect - a local relay (the upstream) accepts a
/// connect before it has dialled anything, so only an answer proves the line is there.
async fn network_up() -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for host in ["1.1.1.1:80", "1.0.0.1:80"] {
        let target: SocketAddr = host.parse().expect("a static address");
        let ask = async {
            let mut stream = match crate::upstream::configured() {
                Some(upstream) => upstream.connect(target).await.ok()?,
                None => crate::egress::tcp_connect_host(&target.ip().to_string(), target.port())
                    .await
                    .ok()?,
            };
            stream
                .write_all(b"HEAD / HTTP/1.0\r\nHost: one.one.one.one\r\n\r\n")
                .await
                .ok()?;
            let mut byte = [0u8; 1];
            match stream.read(&mut byte).await {
                Ok(n) if n > 0 => Some(()),
                _ => None,
            }
        };
        if let Ok(Some(())) = tokio::time::timeout(Duration::from_secs(2), ask).await {
            return true;
        }
    }
    false
}

/// Asked by handoff.rs when a handshake through the proxy failed after the session had already
/// been up. False only when the proxy itself is dead: there is a network, and the proxy did not
/// answer any of ALIVE_TRIES tries inside ALIVE_SECS. Everything else keeps the proxy.
pub(crate) async fn still_alive() -> bool {
    let held = IN_USE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let Some((raw, target)) = held else {
        return false;
    };
    let Ok(mut proxy) = Upstream::parse(&raw) else {
        return false;
    };
    proxy.outer = crate::upstream::configured().map(Box::new);

    // The count starts only when the phone has a network.
    let waiting = Instant::now();
    while !network_up().await {
        if waiting.elapsed() >= Duration::from_secs(NETWORK_WAIT_SECS) {
            // Not an answer either way; the proxy is asked anyway so this cannot wait for ever.
            log::info!("[*] [nway] no sign of a network in {NETWORK_WAIT_SECS}s; asking the handshake proxy anyway");
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    let began = Instant::now();
    let total = Duration::from_secs(ALIVE_SECS);
    for attempt in 1..=ALIVE_TRIES {
        let left = total.saturating_sub(began.elapsed());
        if left.is_zero() {
            break;
        }
        let each = left.min(Duration::from_secs(3));
        if let Ok(Ok(stream)) = tokio::time::timeout(each, proxy.connect(target)).await {
            drop(stream);
            log::info!(
                "[+] [nway] handshake proxy still answers (try {attempt}, {}ms)",
                began.elapsed().as_millis()
            );
            return true;
        }
        tokio::time::sleep(Duration::from_millis(300).min(total.saturating_sub(began.elapsed()))).await;
    }
    log::warn!(
        "[-] [nway] the handshake proxy did not answer {ALIVE_TRIES} tries in {}ms; it is dead",
        began.elapsed().as_millis()
    );
    false
}
// ===== END THE PROXY, ASKED MID-SESSION =====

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
    // 1
    // (added) the proxy's whole time, when the config names it
    let wait = obj.get("hshake_wait_secs").and_then(wait_from);
    *WAIT.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = wait;
    if wait.is_some() { 2 } else { 1 }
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
    // (added) Set by the launcher on the one hidden rung; read once and taken out.
    let hidden_rung = std::env::var("AETHER_HSHAKE_RUNG").is_ok_and(|v| v.trim() == "1");
    if hidden_rung {
        std::env::remove_var("AETHER_HSHAKE_RUNG");
    }
    // (added) the wait, from the config or (a plaintext app) the environment
    let wait_env = std::env::var("AETHER_HSHAKE_WAIT_SECS").ok();
    if wait_env.is_some() {
        std::env::remove_var("AETHER_HSHAKE_WAIT_SECS");
    }
    let wait = take_wait().or_else(|| {
        wait_env.and_then(|v| wait_from(&serde_json::Value::String(v)))
    });
    let Some(raw) = take().or(from_env) else {
        // (added) Said in so many words, so a progress view that waits to learn whether this
        // connection has the step does not have to wait out a timer to find that it has not.
        if !ladder_rung() {
            log::info!("[+] [nway] no handshake proxy on this connection");
        }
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
    // (added) The hidden rung: the launcher asks for one more run through the proxy after the
    // config "as written" did not connect. The config's own gateway is the one that just failed,
    // so it is put aside for this run and the scan chooses another; everything else is the config's.
    if hidden_rung {
        crate::settings::remove("AETHER_PEER");
        if crate::settings::var("AETHER_SCAN").is_err() {
            crate::settings::set("AETHER_SCAN", "turbo");
        }
        if crate::settings::var("AETHER_IP").is_err() {
            crate::settings::set("AETHER_IP", "v4");
        }
        log::info!("[+] [nway] second run through the handshake proxy; the gateway is chosen by the scan");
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
    // let verdict =
    //     tokio::time::timeout(Duration::from_secs(PROBE_SECS), proxy.connect(target)).await;
    // (changed) The test is part of the proxy's time: never longer than the whole wait.
    let probe_secs = wait.map_or(PROBE_SECS, |w| PROBE_SECS.min(w));
    let verdict =
        tokio::time::timeout(Duration::from_secs(probe_secs), proxy.connect(target)).await;
    match verdict {
        Ok(Ok(stream)) => {
            drop(stream);
            // (added) kept for still_alive(), the mid-session question
            *IN_USE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((raw.clone(), target));
            crate::settings::set("AETHER_HANDSHAKE_VIA", &raw);
            // crate::settings::set("AETHER_HANDSHAKE_PROXY_LIMIT", HANDSHAKE_SECS.to_string());
            // (changed) With hshake_wait_secs, the handshake gets what the test left of it;
            // without it, the old twenty seconds.
            let limit = match wait {
                Some(w) => {
                    let spent = began.elapsed().as_millis().div_ceil(1000) as u64;
                    w.saturating_sub(spent).max(1)
                }
                None => DEFAULT_HANDSHAKE_SECS,
            };
            crate::settings::set("AETHER_HANDSHAKE_PROXY_LIMIT", limit.to_string());
            // log::info!(
            //     "[+] [nway] handshake proxy answered in {}ms; the handshake goes through it",
            //     began.elapsed().as_millis()
            // );
            // (changed) The same line, with the limit at the end: the launcher reads it from
            // here to give the run the time it needs, since it never sees the config itself.
            log::info!(
                "[+] [nway] handshake proxy answered in {}ms; the handshake goes through it (limit {}s)",
                began.elapsed().as_millis(),
                limit
            );
        }
        Ok(Err(_)) => {
            log::warn!("[-] [nway] the handshake proxy did not pass its test (refused, or no way out); connecting without it");
        }
        Err(_) => {
            // log::warn!("[-] [nway] the handshake proxy did not answer in {PROBE_SECS}s; connecting without it");
            log::warn!("[-] [nway] the handshake proxy did not answer in {probe_secs}s; connecting without it");
        }
    }
}
