use std::collections::HashSet;

use mqx_bridge::{BridgeConfig, Direction, Protocol, Psk, Restart, Start, Topic};
use mqx_codec::QoS;

use super::{ParseResult, Value, exclusive, invalid, member, required};

pub(super) fn parse(value: Value<'_>, notices: &mut Vec<String>) -> ParseResult<BridgeConfig> {
    let object = value.object()?;
    exclusive(object, "address", "addresses")?;
    exclusive(object, "clientid", "remote_clientid")?;
    exclusive(object, "username", "remote_username")?;
    exclusive(object, "password", "remote_password")?;
    let mut bridge = BridgeConfig::new(required(object, "name")?.string()?);
    for (name, json) in object {
        let value = Value::new(name, json);
        match value.name {
            "name" => (),
            "topics" => {
                let mut seen = std::array::from_fn(|_| HashSet::new());
                for (index, json) in value.array()?.iter().enumerate() {
                    topic(&mut bridge, Value::new("topic", json), notices, &mut seen)
                        .map_err(|error| format!("topics[{index}]: {}", error.0))?;
                }
            }
            _ => directive(&mut bridge, value, notices)?,
        }
    }
    Ok(bridge)
}

// Mosquitto src/conf.c: config__read/config__check_bridges.
pub(super) fn finish(bridge: &mut BridgeConfig) -> ParseResult<()> {
    if bridge.addresses.is_empty() {
        return Err("Invalid bridge configuration: no remote addresses defined.".into());
    }
    if bridge.topics.is_empty() {
        return Err("Invalid bridge configuration: no topics defined.".into());
    }
    bridge.tls.validate()?;
    if bridge.remote_clientid.is_empty() {
        bridge.default_remote_clientid = true;
        bridge.remote_clientid = format!(
            "{}.{}",
            gethostname::gethostname().to_string_lossy(),
            bridge.name
        );
    }
    if bridge.local_clientid.is_empty() {
        bridge.default_local_clientid = true;
        bridge.local_clientid = format!("local.{}", bridge.remote_clientid);
    }
    Ok(())
}

// Mosquitto src/conf.c: config__read_file_core, with typed JSON values.
fn directive(
    bridge: &mut BridgeConfig,
    value: Value<'_>,
    notices: &mut Vec<String>,
) -> ParseResult<()> {
    let name = value.name;
    let string = || value.string();
    let tls = &mut bridge.tls;
    match name {
        "address" | "addresses" => {
            for json in value.array()? {
                bridge
                    .addresses
                    .push(endpoint(Value::new(name, json).text()?)?);
            }
        }
        "clientid" | "remote_clientid" => bridge.remote_clientid = string()?,
        "local_clientid" => bridge.local_clientid = string()?,
        "local_username" => bridge.local_username = Some(string()?),
        "local_password" => bridge.local_password = Some(string()?),
        "username" | "remote_username" => bridge.remote_username = Some(string()?),
        "password" | "remote_password" => bridge.remote_password = Some(string()?),
        "cleansession" => bridge.clean_session = value.boolean()?,
        "local_cleansession" => bridge.local_clean_session = Some(value.boolean()?),
        "notifications" => bridge.notifications = value.boolean()?,
        "notifications_local_only" => bridge.notifications_local_only = value.boolean()?,
        "notification_topic" => bridge.notification_topic = Some(string()?),
        "round_robin" => bridge.round_robin = value.boolean()?,
        "try_private" => bridge.try_private = value.boolean()?,
        "bridge_attempt_unsubscribe" => bridge.attempt_unsubscribe = value.boolean()?,
        "bridge_outgoing_retain" => bridge.outgoing_retain = value.boolean()?,
        "keepalive_interval" => {
            let interval = value.integer()?;
            if interval < 5 {
                notices.push("keepalive interval too low, using 5 seconds.".into());
            }
            bridge.keepalive =
                u16::try_from(interval.max(5)).map_err(|_| "Bridge keepalive value too high.")?;
        }
        "idle_timeout" => {
            let interval = value.integer()?;
            if interval < 1 {
                notices.push("idle_timeout interval too low, using 1 second.".into());
            }
            bridge.idle_timeout = interval.max(1) as u64;
        }
        "threshold" => {
            let threshold = value.integer()?;
            if threshold < 1 {
                notices.push("threshold too low, using 1 message.".into());
            }
            bridge.threshold = threshold.max(1) as usize;
        }
        "start_type" => {
            bridge.start = match value.text()? {
                "automatic" => Start::Automatic,
                "lazy" => Start::Lazy,
                "once" => Start::Once,
                "manual" => return Err("Manual start_type not supported.".into()),
                bad => {
                    return Err(
                        format!("Invalid 'start_type' value in configuration ({bad}).").into(),
                    );
                }
            }
        }
        "restart_timeout" => bridge.restart = restart(value, notices)?,
        "bridge_protocol_version" => {
            bridge.protocol = match value.text()? {
                "mqttv31" => Protocol::V31,
                "mqttv311" => Protocol::V311,
                "mqttv50" => Protocol::V5,
                bad => return Err(invalid(name, bad)),
            }
        }
        "bridge_reload_type" => {
            bridge.reload_immediate = match value.text()? {
                "immediate" => true,
                "lazy" => false,
                bad => {
                    return Err(format!(
                        "Invalid 'bridge_reload_type' value in configuration ({bad})."
                    )
                    .into());
                }
            }
        }
        "bridge_receive_maximum" => {
            let n = value.integer()?;
            if n < 1 {
                return Err("bridge_receive_maximum must be greater than 0.".into());
            }
            bridge.receive_maximum =
                u16::try_from(n).map_err(|_| "bridge_receive_maximum must be lower than 65535.")?;
        }
        "bridge_session_expiry_interval" => {
            bridge.session_expiry = u32::try_from(value.integer()?)
                .map_err(|_| "bridge_session_expiry_interval must not be negative.")?
        }
        "bridge_max_topic_alias" => {
            bridge.max_topic_alias = u16::try_from(value.integer()?)
                .map_err(|_| "bridge_max_topic_alias must be > 0 and <= 65535.")?
        }
        "bridge_max_packet_size" => bridge.max_packet_size = value.nonnegative()?,
        "bridge_tcp_keepalive" => {
            let [idle, interval, counter] = value.array()? else {
                return Err("'bridge_tcp_keepalive' requires [idle, interval, counter].".into());
            };
            let field = |json, label| -> ParseResult<u32> {
                let number = Value::new(name, json).integer()?;
                if number <= 0 {
                    return Err(format!("invalid TCP keepalive {label} value.").into());
                }
                Ok(number as u32)
            };
            bridge.tcp_keepalive = Some((
                field(idle, "idle")?,
                field(interval, "interval")?,
                field(counter, "counter")?,
            ));
        }
        "bridge_tcp_user_timeout" => {
            bridge.tcp_user_timeout = Some(
                u32::try_from(value.integer()?).map_err(|_| "invalid TCP user timeout value.")?,
            )
        }
        "bridge_bind_address" => {
            bridge.bind_address = Some(string()?);
        }
        "bridge_cafile" | "bridge_capath" | "bridge_certfile" | "bridge_keyfile" => {
            let field = match name {
                "bridge_cafile" => &mut tls.cafile,
                "bridge_capath" => &mut tls.capath,
                "bridge_certfile" => &mut tls.certfile,
                _ => &mut tls.keyfile,
            };
            *field = Some(value.path()?);
        }
        "bridge_psk" => tls.psk = Some(Psk::from_hex(value.text()?)?),
        "bridge_identity" => tls.identity = Some(string()?.into()),
        "bridge_alpn" => tls.alpn = Some(string()?),
        "bridge_ciphers" => tls.ciphers = Some(string()?),
        "bridge_ciphers_tls1.3" => tls.ciphers_tls13 = Some(string()?),
        "bridge_tls_version" => tls.version = Some(string()?),
        "bridge_tls_use_os_certs" => tls.use_os_certs = value.boolean()?,
        "bridge_require_ocsp" => tls.require_ocsp = value.boolean()?,
        "bridge_insecure" => {
            tls.insecure = value.boolean()?;
            if tls.insecure {
                notices.push(format!(
                    "Warning: Bridge '{}' using insecure mode.",
                    bridge.name
                ));
            }
        }
        _ => return Err(format!("Unknown configuration variable '{name}'.").into()),
    }
    Ok(())
}

fn endpoint(address: &str) -> ParseResult<(String, u16)> {
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        let (host, suffix) = rest
            .split_once(']')
            .ok_or_else(|| invalid("address", address))?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid("address", address));
        }
        let port = if suffix.is_empty() {
            None
        } else {
            Some(
                suffix
                    .strip_prefix(':')
                    .ok_or_else(|| invalid("address", address))?,
            )
        };
        (host, port)
    } else if address.parse::<std::net::Ipv6Addr>().is_ok() {
        (address, None)
    } else {
        address
            .rsplit_once(':')
            .map_or((address, None), |(host, port)| (host, Some(port)))
    };
    if host.is_empty() || host.contains(['[', ']']) || host.chars().any(char::is_whitespace) {
        return Err(invalid("address", address));
    }
    if host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(invalid("address", address));
    }
    let port = if let Some(port) = port {
        port.parse::<u16>()
            .ok()
            .filter(|&n| n != 0 && port.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| format!("Invalid bridge port value ({port})."))?
    } else {
        1883
    };
    Ok((host.into(), port))
}

fn restart(value: Value<'_>, notices: &mut Vec<String>) -> ParseResult<Restart> {
    let (base, cap, stable) = if value.json.is_array() {
        let args = value.array()?;
        if !(1..=3).contains(&args.len()) {
            return Err("'restart_timeout' requires one to three integers.".into());
        }
        let integer = |json| Value::new(value.name, json).integer();
        (
            integer(&args[0])?,
            args.get(1).map(integer).transpose()?,
            args.get(2).map(integer).transpose()?.unwrap_or(0),
        )
    } else {
        (value.integer()?, None, 0)
    };
    if base < 1 {
        notices.push("restart_timeout interval too low, using 1 second.".into());
    }
    if base > 3600 {
        notices.push("restart_timeout interval too high, using 3600 seconds.".into());
    }
    let base = base.clamp(1, 3600);
    if cap.is_some_and(|cap| cap < base) {
        return Err("backoff cap is lower than the base in restart_timeout.".into());
    }
    if cap.is_some_and(|cap| cap > 7200) {
        notices.push("Error: backoff cap too high, using 7200 seconds.".into());
    }
    if stable < 0 {
        return Err("stable connection period cannot be negative.".into());
    }
    Ok(Restart {
        initial_ms: base as u64 * 1000,
        base_ms: base as u64 * 1000,
        cap_ms: cap.unwrap_or(0).min(7200) as u64 * 1000,
        stable_secs: stable as u64,
    })
}

type TopicKey<'a> = (u8, u8, Option<&'a str>, Option<&'a str>, Option<&'a str>);
type TopicIndex<'a> = [HashSet<TopicKey<'a>>; 4];

fn topic<'a>(
    bridge: &mut BridgeConfig,
    value: Value<'a>,
    notices: &mut Vec<String>,
    seen: &mut TopicIndex<'a>,
) -> ParseResult<()> {
    let object = value.object()?;
    for name in object.keys() {
        if !matches!(
            name.as_str(),
            "pattern" | "direction" | "qos" | "local_prefix" | "remote_prefix"
        ) {
            return Err(format!("Unknown configuration variable '{name}'.").into());
        }
    }
    let optional_text = |v: Value<'a>| -> ParseResult<Option<&'a str>> {
        if v.raw_text()?.is_empty() {
            Ok(None)
        } else {
            v.text().map(Some)
        }
    };
    let pattern = optional_text(required(object, "pattern")?)?;
    let direction = match member(object, "direction").map(Value::text).transpose()? {
        None => Direction::Out,
        Some(text) if text.eq_ignore_ascii_case("out") => Direction::Out,
        Some(text) if text.eq_ignore_ascii_case("in") => Direction::In,
        Some(text) if text.eq_ignore_ascii_case("both") => Direction::Both,
        Some(text) => return Err(format!("Invalid bridge topic direction '{text}'.").into()),
    };
    let qos = match member(object, "qos")
        .map(Value::integer)
        .transpose()?
        .unwrap_or(0)
    {
        0 => QoS::AtMostOnce,
        1 => QoS::AtLeastOnce,
        2 => QoS::ExactlyOnce,
        level => return Err(format!("Invalid bridge QoS level '{level}'.").into()),
    };
    let local_prefix = member(object, "local_prefix")
        .map(optional_text)
        .transpose()?
        .flatten();
    let remote_prefix = member(object, "remote_prefix")
        .map(optional_text)
        .transpose()?
        .flatten();
    for (prefix, which) in [(local_prefix, "local"), (remote_prefix, "remote")] {
        if let Some(prefix) = prefix
            && mqx_topic::validate_topic_name(prefix).is_err()
        {
            return Err(format!("Invalid bridge topic {which} prefix '{prefix}'.").into());
        }
    }
    if pattern.is_none() && (local_prefix.is_none() || remote_prefix.is_none()) {
        return Err("Invalid bridge remapping.".into());
    }
    // bridge_topic.c: bridge__find_topic lets a missing old pattern match
    // any new one, and compares prefixes only when present in both topics.
    // Index each old topic by its prefix presence mask, storing the
    // projections for every subset so a duplicate check never scans topics.
    let mask = usize::from(local_prefix.is_some()) | (usize::from(remote_prefix.is_some()) << 1);
    let key = |pattern, subset: usize| {
        (
            direction as u8,
            qos as u8,
            pattern,
            if subset & 1 != 0 { local_prefix } else { None },
            if subset & 2 != 0 { remote_prefix } else { None },
        )
    };
    if seen.iter().enumerate().any(|(old_mask, entries)| {
        let shared = old_mask & mask;
        entries.contains(&key(None, shared))
            || (pattern.is_some() && entries.contains(&key(pattern, shared)))
    }) {
        notices.push(format!(
            "Duplicate bridge topic '{}', skipping",
            pattern.unwrap_or("\"\"")
        ));
        return Ok(());
    }
    let filter = |prefix: Option<&str>| -> ParseResult<String> {
        let filter = format!("{}{}", prefix.unwrap_or(""), pattern.unwrap_or(""));
        if mqx_topic::validate_topic_filter(&filter).is_err() {
            return Err(
                format!("Invalid bridge topic prefix and pattern combination '{filter}'.").into(),
            );
        }
        Ok(filter)
    };
    let local_filter = filter(local_prefix)?;
    let remote_filter = filter(remote_prefix)?;
    for subset in 0..seen.len() {
        if subset & mask == subset {
            seen[mask].insert(key(pattern, subset));
        }
    }
    bridge.topics.push(Topic {
        pattern: pattern.map(str::to_owned),
        direction,
        qos,
        local_prefix: local_prefix.map(str::to_owned),
        remote_prefix: remote_prefix.map(str::to_owned),
        local_filter,
        remote_filter,
    });
    Ok(())
}
