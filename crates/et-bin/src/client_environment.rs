use std::collections::{BTreeMap, BTreeSet};

use et_cli::tunnel::MAX_UNIX_SOCKET_PATH;
use et_core::packet::Packet;
use et_core::proto::{InitialPayload, TermInit, TerminalPacketType};
use prost::Message;

// Emission limits. They bound only what this client asks `etserver` to put
// in TERMINAL_INIT / JUMPHOST_INIT, sized to what every et.rs etserver and
// etterminal through 0.0.43 accept (128 portable names, 4096-byte values,
// 64 KiB packets). Current terminals accept more, like upstream, but a client
// cannot know which version runs on the server host.

/// Largest serialized TERMINAL_INIT / JUMPHOST_INIT (header included) the
/// server will build from this client's environment and tunnels: what every
/// et.rs etserver and etterminal through 0.0.43 accept.
pub(crate) const MAX_INIT_PACKET_LEN: usize = 64 * 1024;
/// Environment entries sent: what every et.rs etterminal through 0.0.43 accepts.
pub(crate) const MAX_ENVIRONMENT: usize = 128;
/// Environment value bytes sent: what every et.rs etterminal through 0.0.43 accepts.
pub(crate) const MAX_ENV_VALUE: usize = 4096;

const MAX_LOSSY_FORWARD_ENV_VALUE: usize = MAX_UNIX_SOCKET_PATH * 3;

/// Portable `[A-Za-z_][A-Za-z0-9_]*` names: the only ones every et.rs
/// etterminal through 0.0.43 accepts, so the only ones this client sends.
pub(crate) fn portable_environment_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

pub(crate) fn normalize_terminal_type(term: Option<&str>) -> String {
    match term.filter(|term| !term.is_empty()) {
        None => "xterm-256color".to_owned(),
        Some(term) => term.to_owned(),
    }
}

fn locale_priority(name: &str) -> u8 {
    match name {
        "LC_ALL" => 0,
        "LC_CTYPE" => 1,
        "LANG" => 2,
        _ => 3,
    }
}

/// Match arbitrary SendEnv patterns against the local environment. Values still
/// pass through the same terminal protocol size/name validation as locale data.
pub(crate) fn ssh_send_environment(patterns: &[String]) -> Vec<(String, String)> {
    select_send_environment(
        patterns,
        std::env::vars_os().filter_map(|(name, value)| {
            Some((name.into_string().ok()?, value.into_string().ok()?))
        }),
    )
}

fn select_send_environment(
    patterns: &[String],
    environment: impl IntoIterator<Item = (String, String)>,
) -> Vec<(String, String)> {
    let mut selected: Vec<_> = environment
        .into_iter()
        .filter(|(name, value)| {
            portable_environment_name(name)
                && value.len() <= MAX_ENV_VALUE
                && !value.contains('\0')
                && patterns
                    .iter()
                    .any(|pattern| environment_pattern_matches(pattern.as_bytes(), name.as_bytes()))
        })
        .collect();
    selected.sort_by(|a, b| {
        locale_priority(&a.0)
            .cmp(&locale_priority(&b.0))
            .then_with(|| a.0.cmp(&b.0))
    });
    selected
}

pub(crate) fn environment_pattern_matches(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n, mut star, mut retry) = (0, 0, None, 0);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            retry = n;
        } else if let Some(index) = star {
            p = index + 1;
            retry += 1;
            n = retry;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

pub(crate) fn reserved_environment_value_lengths<'a>(
    existing: impl IntoIterator<Item = (&'a str, usize)>,
    forward_environment: impl IntoIterator<Item = &'a str>,
) -> BTreeMap<String, usize> {
    let mut reserved: BTreeMap<_, _> = existing
        .into_iter()
        .map(|(name, value_len)| (name.to_owned(), value_len))
        .collect();
    for name in forward_environment {
        // A successfully bound Unix socket path is at most 107 raw bytes, but
        // `to_string_lossy()` can expand each non-UTF-8 byte to U+FFFD.
        reserved.insert(name.to_owned(), MAX_LOSSY_FORWARD_ENV_VALUE);
    }
    reserved
}

pub(crate) fn locale_environment_capacity(reserved: usize) -> usize {
    MAX_ENVIRONMENT.saturating_sub(reserved)
}

pub(crate) fn bounded_locale_environment(
    candidates: impl IntoIterator<Item = (String, String)>,
    reserved: &BTreeMap<String, usize>,
    flowcontrol: Option<i32>,
    pipe_command: Option<&str>,
) -> Result<Vec<(String, String)>, usize> {
    let mut packet_len = Packet::new(
        TerminalPacketType::TerminalInit as u8,
        TermInit {
            environmentnames: Vec::new(),
            environmentvalues: Vec::new(),
            no_pty: pipe_command.map(|_| true),
            command: pipe_command.map(str::to_owned),
            no_shell: None,
            flowcontrol,
            disconnect_timeout_seconds: None,
            hadreversetunnels: None,
        }
        .encode_to_vec(),
    )
    .wire_len();
    for (name, value_len) in reserved {
        packet_len = packet_len
            .saturating_add(encoded_string_field_len(name.len()))
            .saturating_add(encoded_string_field_len(*value_len));
    }
    if packet_len > MAX_INIT_PACKET_LEN {
        return Err(packet_len);
    }

    let capacity = locale_environment_capacity(reserved.len());
    let mut selected = Vec::with_capacity(capacity);
    let mut seen = BTreeSet::new();
    for (name, value) in candidates {
        if !seen.insert(name.clone()) || reserved.contains_key(&name) || selected.len() == capacity
        {
            continue;
        }
        let addition = encoded_string_field_len(name.len()) + encoded_string_field_len(value.len());
        if packet_len.saturating_add(addition) <= MAX_INIT_PACKET_LEN {
            packet_len += addition;
            selected.push((name, value));
        }
    }
    Ok(selected)
}

pub(crate) fn bound_jumphost_locale_environment(
    payload: &InitialPayload,
    locale: &mut Vec<(String, String)>,
) -> Result<(), usize> {
    let mut modeled = payload.clone();
    modeled.jumphost = Some(true);
    modeled.environmentvariables.extend(locale.iter().cloned());
    loop {
        let packet_len = Packet::new(
            TerminalPacketType::JumphostInit as u8,
            modeled.encode_to_vec(),
        )
        .wire_len();
        if packet_len <= MAX_INIT_PACKET_LEN {
            return Ok(());
        }
        let Some((name, _)) = locale.pop() else {
            return Err(packet_len);
        };
        modeled.environmentvariables.remove(&name);
    }
}

fn encoded_string_field_len(value_len: usize) -> usize {
    1usize
        .saturating_add(varint_len(value_len))
        .saturating_add(value_len)
}

fn varint_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

#[cfg(test)]
mod tests {
    use super::{
        bound_jumphost_locale_environment, locale_environment_capacity, locale_priority,
        normalize_terminal_type, reserved_environment_value_lengths, MAX_INIT_PACKET_LEN,
        MAX_LOSSY_FORWARD_ENV_VALUE,
    };
    use et_core::packet::Packet;
    use et_core::proto::{
        FlowControlMode, InitialPayload, PortForwardSourceRequest, SocketEndpoint, TermInit,
        TerminalPacketType,
    };
    use prost::Message;

    #[test]
    fn arbitrary_sendenv_patterns_are_selected_bounded_and_setenv_wins() {
        let selected = super::select_send_environment(
            &[
                "APP_*".into(),
                "CUSTOM_?".into(),
                "APP_F*".into(),
                "TERM".into(),
            ],
            [
                ("APP_FOO".into(), "local".into()),
                ("CUSTOM_X".into(), "one".into()),
                ("CUSTOM_XX".into(), "not-one".into()),
                ("APP_BAD-NAME".into(), "invalid".into()),
                ("APP_LARGE".into(), "x".repeat(4097)),
                ("APP_NUL".into(), "a\0b".into()),
                ("TERM".into(), "xterm-kitty".into()),
                ("UNRELATED".into(), "secret".into()),
            ],
        );
        assert_eq!(
            selected,
            [
                ("APP_FOO".into(), "local".into()),
                ("CUSTOM_X".into(), "one".into()),
                ("TERM".into(), "xterm-kitty".into()),
            ]
        );
        let merged = super::bounded_locale_environment(
            [
                ("APP_FOO".into(), "configured".into()),
                ("TERM".into(), "xterm-256color".into()),
            ]
            .into_iter()
            .chain(selected),
            &Default::default(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            merged,
            [
                ("APP_FOO".into(), "configured".into()),
                ("TERM".into(), "xterm-256color".into()),
                ("CUSTOM_X".into(), "one".into()),
            ]
        );
        assert!(super::environment_pattern_matches(b"A*B?C", b"AXYBZBQC"));
        assert!(!super::environment_pattern_matches(b"A*B?C", b"AXYBQCZ"));
    }

    #[test]
    fn first_environment_value_wins_even_when_it_does_not_fit() {
        let selected = super::bounded_locale_environment(
            [
                ("LANG".into(), "x".repeat(MAX_INIT_PACKET_LEN)),
                ("LANG".into(), "fallback-must-not-win".into()),
                ("APP".into(), "first".into()),
                ("APP".into(), "last".into()),
                ("SSH_AUTH_SOCK".into(), "forged".into()),
            ],
            &std::collections::BTreeMap::from([("SSH_AUTH_SOCK".into(), 321)]),
            None,
            None,
        )
        .unwrap();
        assert_eq!(selected, [("APP".into(), "first".into())]);
    }

    #[test]
    fn effective_locale_controls_precede_other_categories() {
        assert!(locale_priority("LC_ALL") < locale_priority("LC_CTYPE"));
        assert!(locale_priority("LC_CTYPE") < locale_priority("LANG"));
        assert!(locale_priority("LANG") < locale_priority("LC_000"));
    }

    #[test]
    fn jumphost_packet_budget_preserves_effective_locale_controls() {
        let request = PortForwardSourceRequest {
            source: None,
            destination: Some(SocketEndpoint {
                name: Some("remote-name-padding".to_owned()),
                port: None,
            }),
            environmentvariable: Some("ET_PIPE".to_owned()),
        };
        let payload = InitialPayload {
            jumphost: Some(false),
            reversetunnels: vec![request; 128],
            environmentvariables: Default::default(),
            flowcontrol: None,

            no_pty: None,
            command: None,

            supports_exit_status: None,
            no_shell: None,
            disconnect_timeout_seconds: None,
            x11: None,
        };
        let mut locale = vec![
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("LC_CTYPE".to_owned(), "C.UTF-8".to_owned()),
            ("LANG".to_owned(), "ko_KR.UTF-8".to_owned()),
        ];
        locale.extend((0..15).map(|index| (format!("LC_000_{index:03}"), "x".repeat(4096))));
        assert!(jumphost_packet_len(&payload, &locale) > MAX_INIT_PACKET_LEN);
        bound_jumphost_locale_environment(&payload, &mut locale).unwrap();
        assert!(jumphost_packet_len(&payload, &locale) <= MAX_INIT_PACKET_LEN);
        for name in ["LC_ALL", "LC_CTYPE", "LANG"] {
            assert!(locale.iter().any(|(candidate, _)| candidate == name));
        }
    }

    fn jumphost_packet_len(payload: &InitialPayload, locale: &[(String, String)]) -> usize {
        let mut modeled = payload.clone();
        modeled.jumphost = Some(true);
        modeled.environmentvariables.extend(locale.iter().cloned());
        Packet::new(
            TerminalPacketType::JumphostInit as u8,
            modeled.encode_to_vec(),
        )
        .wire_len()
    }

    #[test]
    fn terminal_environment_budget_includes_opted_in_flow_control_bytes() {
        for mode in [FlowControlMode::Backpressure, FlowControlMode::Discard] {
            // Given: one locale value whose flow-control-free TermInit lands
            // exactly on the local framing limit.
            let reserved = std::collections::BTreeMap::new();
            let name = "LANG".to_owned();
            let value_len = (MAX_INIT_PACKET_LEN - 32..MAX_INIT_PACKET_LEN)
                .find(|value_len| {
                    let init = TermInit {
                        environmentnames: vec![name.clone()],
                        environmentvalues: vec!["x".repeat(*value_len)],
                        flowcontrol: None,

                        no_pty: None,
                        command: None,

                        no_shell: None,
                        disconnect_timeout_seconds: None,
                        hadreversetunnels: None,
                    };
                    Packet::new(TerminalPacketType::TerminalInit as u8, init.encode_to_vec())
                        .wire_len()
                        == MAX_INIT_PACKET_LEN
                })
                .unwrap();

            // When: locale selection budgets the opt-in enum field.
            let selected = super::bounded_locale_environment(
                [(name, "x".repeat(value_len))],
                &reserved,
                Some(mode as i32),
                None,
            )
            .unwrap();

            // Then: the server's actual TermInit remains within the local cap.
            let init = TermInit {
                environmentnames: selected.iter().map(|(name, _)| name.clone()).collect(),
                environmentvalues: selected.into_iter().map(|(_, value)| value).collect(),
                flowcontrol: Some(mode as i32),

                no_pty: None,
                command: None,

                no_shell: None,
                disconnect_timeout_seconds: None,
                hadreversetunnels: None,
            };
            assert!(
                Packet::new(TerminalPacketType::TerminalInit as u8, init.encode_to_vec(),)
                    .wire_len()
                    <= MAX_INIT_PACKET_LEN
            );
        }
    }

    #[test]
    fn absent_flow_control_keeps_the_existing_exact_boundary() {
        let reserved = std::collections::BTreeMap::new();
        let name = "LANG".to_owned();
        let value_len = (MAX_INIT_PACKET_LEN - 32..MAX_INIT_PACKET_LEN)
            .find(|value_len| {
                let init = TermInit {
                    environmentnames: vec![name.clone()],
                    environmentvalues: vec!["x".repeat(*value_len)],
                    flowcontrol: None,

                    no_pty: None,
                    command: None,

                    no_shell: None,
                    disconnect_timeout_seconds: None,
                    hadreversetunnels: None,
                };
                Packet::new(TerminalPacketType::TerminalInit as u8, init.encode_to_vec()).wire_len()
                    == MAX_INIT_PACKET_LEN
            })
            .unwrap();

        let selected = super::bounded_locale_environment(
            [(name, "x".repeat(value_len))],
            &reserved,
            None,
            None,
        )
        .unwrap();

        assert_eq!(selected[0].1.len(), value_len);
    }

    #[test]
    fn locale_capacity_reserves_terminal_environment_entries() {
        assert_eq!(locale_environment_capacity(0), 128);
        assert_eq!(locale_environment_capacity(2), 126);
        assert_eq!(locale_environment_capacity(128), 0);
        assert_eq!(locale_environment_capacity(usize::MAX), 0);
    }

    #[test]
    fn locale_capacity_counts_distinct_reserved_names() {
        let reserved = reserved_environment_value_lengths(
            [("COLORTERM", 9), ("LC_COLLISION", 1)],
            ["ET_PIPE", "ET_PIPE", "LC_COLLISION"],
        );
        assert_eq!(
            reserved.into_keys().collect::<Vec<_>>(),
            ["COLORTERM", "ET_PIPE", "LC_COLLISION"],
        );
        let reserved = reserved_environment_value_lengths(
            [("COLORTERM", 9), ("LC_COLLISION", 1)],
            ["ET_PIPE", "ET_PIPE", "LC_COLLISION"],
        );
        assert_eq!(reserved["COLORTERM"], "truecolor".len());
        assert_eq!(reserved["ET_PIPE"], MAX_LOSSY_FORWARD_ENV_VALUE);
        assert_eq!(reserved["LC_COLLISION"], MAX_LOSSY_FORWARD_ENV_VALUE);
    }

    #[test]
    fn terminal_type_defaults_only_when_unset_or_empty() {
        assert_eq!(normalize_terminal_type(None), "xterm-256color");
        assert_eq!(normalize_terminal_type(Some("")), "xterm-256color");
        for term in [
            "xterm-256color",
            "screen-256color",
            "linux",
            "xterm-ghostty",
            "xterm-kitty",
            "arbitrary-term",
        ] {
            assert_eq!(normalize_terminal_type(Some(term)), term);
        }
    }
}
