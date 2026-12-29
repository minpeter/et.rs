//! Pure text/byte helpers for `etctl`: ANSI stripping, Python-style byte
//! escaping (`sniff`), named-key translation (`key`), duration formatting,
//! and destination host extraction (`open`).

/// Strip ANSI escape sequences (OSC, CSI, 2-byte ESC `[@-Z\-_]`) and `\r`
/// in a single linear pass over arbitrary bytes.
pub fn strip_ansi(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == b'\r' {
            i += 1;
            continue;
        }
        if b == 0x1b && i + 1 < input.len() {
            match input[i + 1] {
                // OSC: ESC ] [^\x07\x1b]* (\x07 | ESC \)
                b']' => {
                    let mut p = i + 2;
                    while p < input.len() && input[p] != 0x07 && input[p] != 0x1b {
                        p += 1;
                    }
                    if p < input.len() && input[p] == 0x07 {
                        i = p + 1;
                        continue;
                    }
                    if p + 1 < input.len() && input[p] == 0x1b && input[p + 1] == b'\\' {
                        i = p + 2;
                        continue;
                    }
                    // Unterminated OSC: upstream's `other` regex still strips `ESC ]`.
                    i += 2;
                    continue;
                }
                // CSI: ESC [ [0-9;?]* [ -/]* [@-~]
                b'[' => {
                    let mut p = i + 2;
                    while p < input.len()
                        && (input[p].is_ascii_digit() || matches!(input[p], b';' | b'?'))
                    {
                        p += 1;
                    }
                    while p < input.len() && (0x20..=0x2f).contains(&input[p]) {
                        p += 1;
                    }
                    if p < input.len() && (0x40..=0x7e).contains(&input[p]) {
                        i = p + 1;
                        continue;
                    }
                    // Incomplete CSI: upstream's `other` regex strips `ESC [`.
                    i += 2;
                    continue;
                }
                // 2-byte ESC sequences: ESC [@-Z\-_]
                next if (b'@'..=b'Z').contains(&next)
                    || matches!(next, b'\\' | b']' | b'^' | b'_') =>
                {
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

/// Escape raw bytes as a Python bytes-literal body (`b'...'`) so every `sniff`
/// record stays on one line and round-trips losslessly.
pub fn escape_bytes(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len());
    for &b in input {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => {
                out.push_str("\\x");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
    out
}

/// Translate a named key (e.g. `enter`, `up`, `f5`, `^c`, or a single char) to
/// the bytes a terminal sends.
pub fn key_to_bytes(key: &str) -> Option<Vec<u8>> {
    let fixed: &[u8] = match key {
        "enter" | "return" => b"\r",
        "tab" => b"\t",
        "esc" | "escape" => b"\x1b",
        "space" => b" ",
        "backspace" | "bs" => b"\x7f",
        "interrupt" | "int" | "intr" => b"\x03",
        "eof" => b"\x04",
        "up" => b"\x1b[A",
        "down" => b"\x1b[B",
        "right" => b"\x1b[C",
        "left" => b"\x1b[D",
        "home" => b"\x1b[H",
        "end" => b"\x1b[F",
        "pageup" | "pgup" => b"\x1b[5~",
        "pagedown" | "pgdn" => b"\x1b[6~",
        "delete" | "del" => b"\x1b[3~",
        "insert" | "ins" => b"\x1b[2~",
        _ => b"",
    };
    if !fixed.is_empty() {
        return Some(fixed.to_vec());
    }
    if let Some(rest) = key.strip_prefix(['f', 'F']) {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            let seq: Option<&[u8]> = match rest.parse::<u8>().ok()? {
                1 => Some(b"\x1bOP"),
                2 => Some(b"\x1bOQ"),
                3 => Some(b"\x1bOR"),
                4 => Some(b"\x1bOS"),
                5 => Some(b"\x1b[15~"),
                6 => Some(b"\x1b[17~"),
                7 => Some(b"\x1b[18~"),
                8 => Some(b"\x1b[19~"),
                9 => Some(b"\x1b[20~"),
                10 => Some(b"\x1b[21~"),
                11 => Some(b"\x1b[23~"),
                12 => Some(b"\x1b[24~"),
                _ => None,
            };
            if let Some(seq) = seq {
                return Some(seq.to_vec());
            }
        }
    }
    let bytes = key.as_bytes();
    if bytes.len() == 2 && bytes[0] == b'^' {
        let upper = bytes[1].to_ascii_uppercase();
        if (b'@'..=b'_').contains(&upper) {
            return Some(vec![upper - b'@']);
        }
        return None;
    }
    if key.len() == 1 {
        return Some(bytes.to_vec());
    }
    None
}

/// Format an elapsed duration in seconds like upstream `humanizeDuration`.
pub fn humanize_duration(seconds: i64) -> String {
    let s = seconds.max(0);
    let d = s / 86_400;
    let h = (s % 86_400) / 3_600;
    let m = (s % 3_600) / 60;
    let sec = s % 60;
    if d > 0 {
        format!("{d}d{h}h")
    } else if h > 0 {
        format!("{h}h{m}m")
    } else if m > 0 {
        format!("{m}m{sec}s")
    } else {
        format!("{sec}s")
    }
}

/// Extract the host component from `[user@]host[:port]` (including bracketed IPv6).
pub fn host_part(dest: &str) -> &str {
    let without_user = dest.rsplit_once('@').map_or(dest, |(_, host)| host);
    if let Some(rest) = without_user.strip_prefix('[') {
        if let Some((v6, _)) = rest.split_once(']') {
            return v6;
        }
    }
    if without_user.matches(':').count() == 1 {
        without_user
            .split_once(':')
            .map_or(without_user, |(h, _)| h)
    } else {
        without_user
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_csi_osc_and_cr() {
        let input = b"\x1b]0;title\x07\x1b[31mred\x1b[0m\r\n\x1b]133;D;0\x1b\\ok\x1bM!";
        assert_eq!(strip_ansi(input), b"red\nok!");
    }

    #[test]
    fn escape_bytes_matches_python_bytes_literal() {
        assert_eq!(
            escape_bytes(b"hi\r\n\t\\'a\x00\x1b\xff"),
            r"hi\r\n\t\\\'a\x00\x1b\xff"
        );
    }

    #[test]
    fn key_to_bytes_covers_named_function_ctrl_and_literals() {
        assert_eq!(key_to_bytes("enter").unwrap(), b"\r");
        assert_eq!(key_to_bytes("up").unwrap(), b"\x1b[A");
        assert_eq!(key_to_bytes("interrupt").unwrap(), b"\x03");
        assert_eq!(key_to_bytes("int").unwrap(), b"\x03");
        assert_eq!(key_to_bytes("bs").unwrap(), b"\x7f");
        assert_eq!(key_to_bytes("pgup").unwrap(), b"\x1b[5~");
        assert_eq!(key_to_bytes("ins").unwrap(), b"\x1b[2~");
        assert_eq!(key_to_bytes("eof").unwrap(), b"\x04");
        assert_eq!(key_to_bytes("f1").unwrap(), b"\x1bOP");
        assert_eq!(key_to_bytes("F12").unwrap(), b"\x1b[24~");
        assert_eq!(key_to_bytes("^c").unwrap(), b"\x03");
        assert_eq!(key_to_bytes("^]").unwrap(), b"\x1d");
        assert_eq!(key_to_bytes("x").unwrap(), b"x");
        assert!(key_to_bytes("f13").is_none());
        assert!(key_to_bytes("bogus").is_none());
        assert!(key_to_bytes("^1").is_none());
    }

    #[test]
    fn humanize_duration_formats_ranges() {
        assert_eq!(humanize_duration(-5), "0s");
        assert_eq!(humanize_duration(45), "45s");
        assert_eq!(humanize_duration(125), "2m5s");
        assert_eq!(humanize_duration(3720), "1h2m");
        assert_eq!(humanize_duration(90_000), "1d1h");
    }

    #[test]
    fn host_part_strips_user_and_port() {
        assert_eq!(host_part("alice@example.com:2022"), "example.com");
        assert_eq!(host_part("example.com"), "example.com");
        assert_eq!(host_part("bob@[2001:db8::1]:2022"), "2001:db8::1");
        assert_eq!(host_part("2001:db8::1"), "2001:db8::1");
    }
}
