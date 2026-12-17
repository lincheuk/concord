use std::collections::HashMap;

use serde_json::{Value, json};

use super::decode::{insert_text, into_map};
use super::urlx::{Link, unique_name};
use crate::Map;

const NAIVE_PORT: &str = "443";

fn remarks(link: &Link, port: &str) -> String {
    if link.fragment.is_empty() {
        format!("{}:{port}", link.host)
    } else {
        link.fragment.clone()
    }
}

pub(super) fn anytls(line: &str, names: &mut HashMap<String, u32>, out: &mut Vec<Map>) {
    let Some(link) = Link::parse(line) else {
        return;
    };
    if link.host.is_empty() || link.port.is_empty() {
        return;
    }
    let username = link.username().to_string();
    let password = link.password.clone().unwrap_or_else(|| username.clone());
    out.push(into_map(json!({
        "name": unique_name(names, &remarks(&link, &link.port)),
        "type": "anytls",
        "server": link.host,
        "port": link.port,
        "username": username,
        "password": password,
        "sni": link.get("sni"),
        "fingerprint": link.get("hpkp"),
        "skip-cert-verify": link.get("insecure") == "1",
        "udp": true,
    })));
}

/// DuckSoft's NaiveProxy URI: `naive+https://` or `naive+quic://`, port 443 when left out,
/// `extra-headers` as `Name: value` lines joined by CRLF, and the `sni` and `insecure-concurrency`
/// v2rayN and NekoBox add. `padding` is ignored: the node negotiates padding with its server.
pub(super) fn naive(
    scheme: &str,
    line: &str,
    names: &mut HashMap<String, u32>,
    out: &mut Vec<Map>,
) {
    let Some(link) = Link::parse(line) else {
        return;
    };
    if link.host.is_empty() {
        return;
    }
    let port = if link.port.is_empty() {
        NAIVE_PORT
    } else {
        link.port.as_str()
    };
    let mut map = into_map(json!({
        "name": unique_name(names, &remarks(&link, port)),
        "type": "naive",
        "server": link.host,
        "port": port,
        "username": link.username(),
        "password": link.password.as_deref().unwrap_or_default(),
        "quic": scheme == "naive+quic",
    }));
    let headers: Map = link
        .get("extra-headers")
        .split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_string(), Value::from(value.trim())))
        .filter(|(name, _)| !name.is_empty())
        .collect();
    if !headers.is_empty() {
        map.insert("headers".into(), Value::Object(headers));
    }
    insert_text(&mut map, "sni", link.get("sni"));
    if let Ok(count) = link.get("insecure-concurrency").parse::<u32>() {
        map.insert("insecure-concurrency".into(), Value::from(count));
    }
    out.push(map);
}

fn split_bud_ports(line: &str) -> (String, String) {
    let Some(at) = line.find("://") else {
        return (line.to_string(), String::new());
    };
    let (head, rest) = line.split_at(at + 3);
    let (auth, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let (userinfo, auth) = match auth.rfind('@') {
        Some(i) => auth.split_at(i + 1),
        None => ("", auth),
    };
    let colon = if let Some(bracket) = auth.rfind(']') {
        auth.get(bracket..)
            .and_then(|s| s.find(':'))
            .map(|i| bracket + i)
    } else {
        auth.rfind(':')
    };
    let Some(colon) = colon else {
        return (line.to_string(), String::new());
    };
    let (host, ports) = auth.split_at(colon);
    let ports = ports.trim_start_matches(':');
    if !ports.contains([',', '-']) {
        return (line.to_string(), String::new());
    }
    let first = ports.split([',', '-']).next().unwrap_or_default();
    if first.is_empty() {
        return (line.to_string(), String::new());
    }
    (
        format!("{head}{userinfo}{host}:{first}{tail}"),
        ports.to_string(),
    )
}

fn first_non_empty<'a>(link: &'a Link, keys: &[&str]) -> &'a str {
    keys.iter()
        .map(|k| link.get(k))
        .find(|v| !v.is_empty())
        .unwrap_or_default()
}

pub(super) fn bud(line: &str, names: &mut HashMap<String, u32>, out: &mut Vec<Map>) {
    let (hop_line, authority_ports) = split_bud_ports(line);
    let Some(link) = Link::parse(&hop_line) else {
        return;
    };
    if link.host.is_empty() {
        return;
    }
    let ports = if !authority_ports.is_empty() {
        authority_ports
    } else {
        link.get("ports").to_string()
    };
    let port = if !link.port.is_empty() {
        link.port.clone()
    } else if !ports.is_empty() {
        ports.split([',', '-']).next().unwrap_or("443").to_string()
    } else {
        "443".to_string()
    };
    let server_key = first_non_empty(&link, &["key", "server-key", "pbk"]);
    let user = link.username();
    if server_key.is_empty() || (user.is_empty() && link.get("user-secret").is_empty()) {
        return;
    }
    let mut map = into_map(json!({
        "name": unique_name(names, &remarks(&link, &port)),
        "type": "bud",
        "server": link.host,
        "port": port,
        "server-key": server_key,
    }));
    insert_text(&mut map, "ports", &ports);
    let query_secret = link.get("user-secret");
    if !query_secret.is_empty() {
        map.insert("user-secret".into(), Value::from(query_secret));
    } else if super::decode::truthy(link.get("secret")) {
        insert_text(&mut map, "user-secret", user);
    } else {
        insert_text(&mut map, "user-key", user);
    }
    insert_text(&mut map, "appearance", link.get("appearance"));
    insert_text(
        &mut map,
        "auth-path",
        first_non_empty(&link, &["path", "auth-path"]),
    );
    insert_text(&mut map, "sni", link.get("sni"));
    insert_text(
        &mut map,
        "fingerprint",
        first_non_empty(&link, &["pin", "cert-pin", "fingerprint"]),
    );
    if super::decode::truthy(link.get("insecure")) {
        map.insert("skip-cert-verify".into(), Value::Bool(true));
    }
    insert_text(
        &mut map,
        "congestion-controller",
        first_non_empty(&link, &["cc", "congestion"]),
    );
    insert_text(&mut map, "up", link.get("up"));
    insert_text(&mut map, "down", link.get("down"));
    insert_text(&mut map, "cipher", link.get("cipher"));
    insert_text(&mut map, "quic", link.get("quic"));
    insert_text(&mut map, "hop-interval", link.get("hop-interval"));
    insert_text(&mut map, "hop-silence", link.get("hop-silence"));
    if let Some(zero_rtt) = super::decode::parse_go_bool(link.get("zero-rtt")) {
        map.insert("zero-rtt".into(), Value::Bool(zero_rtt));
    }
    if super::decode::truthy(link.get("fast-open")) {
        map.insert("fast-open".into(), Value::Bool(true));
    }
    if let Ok(padding) = link.get("padding").parse::<u64>() {
        map.insert("padding".into(), Value::from(padding));
    }
    if let Ok(ack) = link.get("ack-threshold").parse::<u64>() {
        map.insert("ack-threshold".into(), Value::from(ack));
    }
    if let Some(udp) = super::decode::parse_go_bool(link.get("udp")) {
        map.insert("udp".into(), Value::Bool(udp));
    }
    out.push(map);
}
