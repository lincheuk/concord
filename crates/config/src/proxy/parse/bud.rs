use super::*;
use crate::proxy::BudOpts;

const MIN_USER_SECRET_LEN: usize = 16;
const MAX_PADDING: u16 = 4096;
const MAX_ACK_THRESHOLD: u32 = 100;

fn parse_key_32(field: &str, text: &str) -> R<()> {
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(text.trim().as_bytes()) else {
        return Err(Fail::Hard(ConfigError::new(format!(
            "bud invalid '{field}': expected URL-safe unpadded base64"
        ))));
    };
    if bytes.len() != 32 {
        return Err(Fail::Hard(ConfigError::new(format!(
            "bud invalid '{field}': expected 32 bytes"
        ))));
    }
    Ok(())
}

fn parse_hop_silence(f: &mut Fields<'_>) -> R<Option<u64>> {
    let Some(raw) = f.opt_string("hop-silence")? else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.eq_ignore_ascii_case("off") {
        return Ok(Some(0));
    }
    let secs = trimmed
        .parse::<u64>()
        .map_err(|_| Fail::Hard(ConfigError::new("bud invalid 'hop-silence'")))?;
    Ok(Some(secs))
}

fn parse_auth_keys(f: &mut Fields<'_>) -> R<(String, String, String)> {
    let server_key = f.req_string("server-key")?;
    if !server_key.is_empty() {
        parse_key_32("server-key", &server_key)?;
    }
    let user_key = f.string("user-key")?;
    let user_secret = f.string("user-secret")?;
    if user_key.is_empty() && user_secret.is_empty() {
        return Err(Fail::Hard(ConfigError::new(
            "bud requires 'user-key' or 'user-secret'",
        )));
    }
    if !user_key.is_empty() && !user_secret.is_empty() {
        return Err(Fail::Hard(ConfigError::new(
            "bud 'user-key' and 'user-secret' are mutually exclusive",
        )));
    }
    if !user_key.is_empty() {
        parse_key_32("user-key", &user_key)?;
    } else if user_secret.len() < MIN_USER_SECRET_LEN {
        return Err(Fail::Hard(ConfigError::new(
            "bud 'user-secret' must be at least 16 bytes",
        )));
    }
    Ok((server_key, user_key, user_secret))
}

fn validate_appearance(
    appearance: &str,
    auth_path: &str,
    ports: &str,
    hop_interval: &str,
    hop_silence: Option<u64>,
    zero_rtt: Option<bool>,
    cipher: &str,
) -> R<()> {
    let is_h3 = match appearance {
        "" | "stealth" => false,
        "h3" => true,
        _ => {
            return Err(Fail::Hard(ConfigError::new(
                "bud 'appearance' must be 'stealth' or 'h3'",
            )));
        }
    };
    if is_h3 {
        if !auth_path.starts_with('/') || auth_path.contains('?') {
            return Err(Fail::Hard(ConfigError::new(
                "bud 'auth-path' is required for h3, must start with '/' and have no query",
            )));
        }
        if !ports.is_empty() {
            return Err(Fail::Hard(ConfigError::new(
                "bud 'ports' cannot be used with h3 appearance",
            )));
        }
        if !hop_interval.is_empty() || hop_silence.is_some() {
            return Err(Fail::Hard(ConfigError::new(
                "bud port hopping cannot be used with h3 appearance",
            )));
        }
        if zero_rtt == Some(true) {
            return Err(Fail::Hard(ConfigError::new(
                "bud 'zero-rtt' cannot be enabled with h3 appearance",
            )));
        }
        if !matches!(cipher, "" | "auto") {
            return Err(Fail::Hard(ConfigError::new(
                "bud 'cipher' cannot be set with h3 appearance",
            )));
        }
        return Ok(());
    }
    if !auth_path.is_empty() {
        return Err(Fail::Hard(ConfigError::new(
            "bud 'auth-path' can only be used with h3 appearance",
        )));
    }
    if !matches!(
        cipher,
        "" | "auto" | "aes" | "aes-128-gcm" | "chacha" | "chacha20-poly1305"
    ) {
        return Err(Fail::Hard(ConfigError::new(
            "bud 'cipher' must be auto, aes, or chacha",
        )));
    }
    Ok(())
}

pub(super) fn parse(f: &mut Fields<'_>) -> R<BudOpts> {
    let server = f.req_string("server")?;
    let port = f.u16("port")?;
    let ports = port_or_ports(f, port, "ports", "bud")?;
    let udp = f.opt_bool("udp")?.unwrap_or(true);
    let (server_key, user_key, user_secret) = parse_auth_keys(f)?;

    let appearance = f.string("appearance")?.trim().to_ascii_lowercase();
    let auth_path = f.string("auth-path")?;
    let cipher = f.string("cipher")?.trim().to_ascii_lowercase();
    let zero_rtt = f.opt_bool("zero-rtt")?;
    let hop_interval = f.string("hop-interval")?;
    let hop_silence = parse_hop_silence(f)?;
    validate_appearance(
        &appearance,
        &auth_path,
        &ports,
        &hop_interval,
        hop_silence,
        zero_rtt,
        &cipher,
    )?;

    let congestion_controller = f
        .string("congestion-controller")?
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        congestion_controller.as_str(),
        "" | "bbr" | "cubic" | "brutal"
    ) {
        return Err(Fail::Hard(ConfigError::new(
            "bud 'congestion-controller' must be bbr, cubic, or brutal",
        )));
    }
    let up = f.string("up")?;
    let down = f.string("down")?;
    if congestion_controller == "brutal" && up.trim().is_empty() {
        return Err(Fail::Hard(ConfigError::new(
            "bud 'up' rate is required when congestion-controller is brutal",
        )));
    }

    let quic = f.string("quic")?.trim().to_ascii_lowercase();
    if !matches!(quic.as_str(), "" | "auto" | "block" | "tunnel") {
        return Err(Fail::Hard(ConfigError::new(
            "bud 'quic' must be auto, block, or tunnel",
        )));
    }

    let padding = f.u16("padding")?;
    if padding > MAX_PADDING {
        return Err(Fail::Hard(ConfigError::new(
            "bud 'padding' must be at most 4096",
        )));
    }
    let ack_threshold = f.u32("ack-threshold")?;
    if ack_threshold > MAX_ACK_THRESHOLD {
        return Err(Fail::Hard(ConfigError::new(
            "bud 'ack-threshold' must be 1 to 100",
        )));
    }

    Ok(BudOpts {
        server,
        port,
        ports,
        udp,
        server_key,
        user_key,
        user_secret,
        appearance,
        auth_path,
        sni: f.string("sni")?,
        ca: f.string("ca")?,
        ca_str: f.string("ca-str")?,
        fingerprint: f.string("fingerprint")?,
        skip_cert_verify: f.boolean("skip-cert-verify")?,
        cipher,
        zero_rtt,
        hop_interval,
        hop_silence,
        congestion_controller,
        up,
        down,
        quic,
        fast_open: f.boolean("fast-open")?,
        padding,
        recv_window_conn: f.u64("recv-window-conn")?,
        recv_window: f.u64("recv-window")?,
        ack_threshold,
        handshake_timeout: f.u64("handshake-timeout")?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use serde_json::{Value, json};

    use crate::proxy::{ProxyDef, ProxyKind, ProxyParse};
    use crate::{Capabilities, parse_proxy};

    const KEY_A: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    const KEY_B: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";

    fn parse(value: Value) -> Result<ProxyParse, crate::ConfigError> {
        parse_proxy(value.as_object().unwrap(), &Capabilities::full())
    }

    fn bud(value: Value) -> (ProxyDef, super::BudOpts) {
        let ProxyParse::Ok(def) = parse(value).unwrap() else {
            panic!("bud was quarantined");
        };
        let ProxyKind::Bud(opts) = &def.kind else {
            panic!("not bud: {:?}", def.kind);
        };
        let opts = (**opts).clone();
        (*def, opts)
    }

    #[test]
    fn parses_stealth_and_h3_options() {
        let (_, stealth) = bud(json!({
            "name": "b1",
            "type": "bud",
            "server": "bud.example",
            "ports": "443,20000-20063",
            "server-key": KEY_A,
            "user-key": KEY_B,
            "hop-interval": 30,
            "hop-silence": "off",
            "congestion-controller": "brutal",
            "up": "50",
            "down": "100 Mbps",
            "cipher": "chacha",
            "quic": "block",
            "zero-rtt": false,
            "fast-open": true,
            "padding": 128,
            "ack-threshold": 10,
        }));
        assert!(stealth.udp);
        assert_eq!(stealth.ports, "443,20000-20063");
        assert_eq!(stealth.hop_interval, "30");
        assert_eq!(stealth.hop_silence, Some(0));
        assert_eq!(stealth.zero_rtt, Some(false));
        assert!(stealth.fast_open);

        let (_, h3) = bud(json!({
            "name": "b2",
            "type": "bud",
            "server": "bud.example",
            "port": 443,
            "server-key": KEY_A,
            "user-secret": "0123456789abcdef",
            "appearance": "h3",
            "auth-path": "/api/v2/session",
            "sni": "cdn.example",
            "fingerprint": "00".repeat(32),
            "udp": false,
        }));
        assert!(!h3.udp);
        assert_eq!(h3.appearance, "h3");
        assert_eq!(h3.auth_path, "/api/v2/session");
        assert_eq!(h3.sni, "cdn.example");
    }

    #[test]
    fn rejects_invalid_combinations() {
        for bad in [
            json!({"name": "n", "type": "bud", "server": "x", "port": 443, "server-key": KEY_A}),
            json!({"name": "n", "type": "bud", "server": "x", "port": 443, "server-key": KEY_A, "user-key": KEY_B, "user-secret": "0123456789abcdef"}),
            json!({"name": "n", "type": "bud", "server": "x", "port": 443, "server-key": KEY_A, "user-secret": "short"}),
            json!({"name": "n", "type": "bud", "server": "x", "port": 443, "server-key": KEY_A, "user-key": KEY_B, "appearance": "h3"}),
            json!({"name": "n", "type": "bud", "server": "x", "port": 443, "server-key": KEY_A, "user-key": KEY_B, "appearance": "h3", "auth-path": "/s", "zero-rtt": true}),
            json!({"name": "n", "type": "bud", "server": "x", "port": 443, "server-key": KEY_A, "user-key": KEY_B, "congestion-controller": "brutal"}),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }
}
