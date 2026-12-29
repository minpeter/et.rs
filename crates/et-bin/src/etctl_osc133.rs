//! Linear-time OSC 133 semantic-prompt parsing for `etctl run`.
//!
//! Port of upstream EternalTerminal `src/terminal/Osc133.hpp` (including #895's
//! linear-time scanning that avoids backtracking regexes on remote-controlled
//! terminal output).

use memchr::memchr;

/// A located OSC 133 mark (`C` or `D`) in a byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Osc133Mark {
    /// Index of the mark's leading ESC byte.
    pub pos: usize,
    /// Index immediately after the mark's BEL (`\x07`) or ST (`ESC \`) terminator.
    pub end: usize,
    /// Parsed numeric exit code for `D` marks, or `-1` when absent / overflowing / `C`.
    pub code: i32,
}

/// Find the next terminated OSC 133 `mark` (`b'C'` or `b'D'`) at or after `from`.
pub fn find_mark(bytes: &[u8], from: usize, mark: u8) -> Option<Osc133Mark> {
    let mut offset = from;
    while offset < bytes.len() {
        let rel = memchr(0x1b, &bytes[offset..])?;
        let i = offset + rel;
        offset = i + 1;
        if bytes.len() - i < 7 || &bytes[i..i + 6] != b"\x1b]133;" || bytes[i + 6] != mark {
            continue;
        }
        let mut p = i + 7;
        let mut parsed_code: i32 = -1;
        if mark == b'D' && p < bytes.len() && bytes[p] == b';' {
            let mut q = p + 1;
            let mut value: i32 = 0;
            let mut overflow = false;
            while q < bytes.len() && bytes[q].is_ascii_digit() {
                let digit = i32::from(bytes[q] - b'0');
                if value > (i32::MAX - digit) / 10 {
                    overflow = true;
                } else if !overflow {
                    value = value * 10 + digit;
                }
                q += 1;
            }
            if q > p + 1 && !overflow {
                parsed_code = value;
            }
            p = q;
        }
        // One pass for the terminator: BEL, or ST (ESC \). Another ESC first
        // means this mark is still unterminated; outer loop resumes after i.
        let mut t = p;
        while t < bytes.len() {
            if bytes[t] == 0x07 {
                return Some(Osc133Mark {
                    pos: i,
                    end: t + 1,
                    code: parsed_code,
                });
            }
            if bytes[t] == 0x1b {
                if t + 1 < bytes.len() && bytes[t + 1] == b'\\' {
                    return Some(Osc133Mark {
                        pos: i,
                        end: t + 2,
                        code: parsed_code,
                    });
                }
                break;
            }
            t += 1;
        }
    }
    None
}

/// True if `bytes` contains a terminated OSC 133 mark of kind `mark`.
pub fn contains_mark(bytes: &[u8], mark: u8) -> bool {
    find_mark(bytes, 0, mark).is_some()
}

/// Return the start of an SGR (`ESC [ [0-9;]* m`) ending at `end`, or `end` if absent.
fn sgr_start(bytes: &[u8], begin: usize, end: usize) -> usize {
    if end <= begin || bytes[end - 1] != b'm' {
        return end;
    }
    let mut p = end - 1;
    while p > begin && (bytes[p - 1].is_ascii_digit() || bytes[p - 1] == b';') {
        p -= 1;
    }
    if p < begin + 2 || bytes[p - 1] != b'[' || bytes[p - 2] != 0x1b {
        return end;
    }
    p - 2
}

/// Recognize `SGR* glyph SGR* space-pad CR (space? CR)*` ending at `end`.
fn eol_dance_start(bytes: &[u8], begin: usize, end: usize) -> usize {
    let mut p = end;
    if p <= begin || bytes[p - 1] != b'\r' {
        return end;
    }
    loop {
        p -= 1;
        if p >= begin + 2 && bytes[p - 1] == b' ' && bytes[p - 2] == b'\r' {
            p -= 1;
        }
        if !(p > begin && bytes[p - 1] == b'\r') {
            break;
        }
    }
    let pad_end = p;
    while p > begin && bytes[p - 1] == b' ' {
        p -= 1;
    }
    if p == pad_end {
        return end;
    }
    loop {
        let next = sgr_start(bytes, begin, p);
        if next < p {
            p = next;
        } else {
            break;
        }
    }
    if p == begin || matches!(bytes[p - 1], 0x1b | b'\r' | b'\n' | b' ') {
        return end;
    }
    if bytes[p - 1] < 0x80 {
        p -= 1;
    } else {
        // Consume one complete multi-byte UTF-8 glyph (e.g. fish's default `⏎`),
        // bounded to at most 4 bytes so scanning stays strictly O(1).
        let mut q = p - 1;
        let min_q = p.saturating_sub(4).max(begin);
        while q > min_q && (bytes[q] & 0b1100_0000) == 0b1000_0000 {
            q -= 1;
        }
        if std::str::from_utf8(&bytes[q..p]).is_ok_and(|s| s.chars().count() == 1) {
            p = q;
        } else {
            return end;
        }
    }
    loop {
        let next = sgr_start(bytes, begin, p);
        if next < p {
            p = next;
        } else {
            break;
        }
    }
    p
}

/// Return the end of an eligible prompt-prep sequence at `begin`, or `begin`.
fn prep_end(bytes: &[u8], begin: usize, end: usize, leading: bool) -> usize {
    if begin >= end {
        return begin;
    }
    if leading && bytes[begin] == b'\r' {
        let mut p = begin + 1;
        while p < end && bytes[p] == b'\r' {
            p += 1;
        }
        return p;
    }
    if bytes[begin] != 0x1b || end - begin < 2 {
        return begin;
    }
    if end - begin >= 8
        && &bytes[begin..begin + 7] == b"\x1b[?2004"
        && matches!(bytes[begin + 7], b'h' | b'l')
    {
        return begin + 8;
    }
    if leading && bytes[begin + 1] == b'[' {
        let mut p = begin + 2;
        while p < end && matches!(bytes[p], b'0' | b';') {
            p += 1;
        }
        if p < end && bytes[p] == b'm' {
            return p + 1;
        }
        return begin;
    }
    if bytes[begin + 1] != b']' {
        return begin;
    }
    let mut p = begin + 2;
    if end - p >= 5 && &bytes[p..p + 5] == b"1337;" {
        p += 5;
    } else if end - p >= 2 && &bytes[p..p + 2] == b"7;" {
        p += 2;
    } else if end - p >= 5 && &bytes[p..p + 4] == b"133;" && (b'A'..=b'D').contains(&bytes[p + 4]) {
        p += 5;
    } else if leading && end - p >= 2 && (b'0'..=b'2').contains(&bytes[p]) && bytes[p + 1] == b';' {
        p += 2;
    } else {
        return begin;
    }
    while p < end {
        if bytes[p] == 0x07 {
            return p + 1;
        }
        if bytes[p] == 0x1b {
            return if p + 1 < end && bytes[p + 1] == b'\\' {
                p + 2
            } else {
                begin
            };
        }
        p += 1;
    }
    begin
}

/// Strip prompt-prep sequences from both ends of a command output slice.
///
/// Linear-time: visits each ESC at most once so adversarial or repetitive
/// prompt output cannot trigger quadratic scanning.
pub fn trim_prompt_prep(bytes: &[u8]) -> &[u8] {
    let mut begin = 0usize;
    let mut end = bytes.len();
    loop {
        let next = prep_end(bytes, begin, end, true);
        if next > begin {
            begin = next;
        } else {
            break;
        }
    }
    let mut escs = Vec::new();
    let mut scan = begin;
    while scan < end {
        let Some(rel) = memchr(0x1b, &bytes[scan..end]) else {
            break;
        };
        let pos = scan + rel;
        escs.push(pos);
        scan = pos + 1;
    }
    let mut cached_esc: Option<usize> = None;
    let mut cached_prep_end = 0usize;
    while end > begin {
        while escs.last().is_some_and(|&esc| esc >= end) {
            escs.pop();
        }
        let mut esc = escs.last().copied();
        // A trailing ST's ESC does not start the sequence.
        if let Some(last) = esc {
            if last + 2 == end && bytes[end - 1] == b'\\' {
                esc = if escs.len() >= 2 {
                    Some(escs[escs.len() - 2])
                } else {
                    None
                };
            }
        }
        if let Some(e) = esc {
            if cached_esc != Some(e) {
                cached_esc = Some(e);
                cached_prep_end = prep_end(bytes, e, end, false);
            }
            if cached_prep_end == end {
                end = e;
                continue;
            }
        }
        let next = eol_dance_start(bytes, begin, end);
        if next == end {
            break;
        }
        end = next;
    }
    &bytes[begin..end]
}

/// Extract a command's trimmed output and exit code from an OSC-133 stream.
///
/// Anchors on the first `C` (skipping any orphan `D` marks from an interrupted
/// prior prompt), takes the first `D` at or after it, and starts the body after
/// the last `C` before that `D`.
pub fn extract_osc133(acc: &[u8]) -> Option<(Vec<u8>, i32)> {
    let first_c = find_mark(acc, 0, b'C')?;
    let done_d = find_mark(acc, first_c.pos, b'D')?;

    let mut body_start = first_c.end;
    let mut next_from = first_c.end;
    while let Some(c) = find_mark(acc, next_from, b'C') {
        if c.pos < done_d.pos {
            body_start = c.end;
            next_from = c.end;
        } else {
            break;
        }
    }

    let body = trim_prompt_prep(&acc[body_start..done_d.pos]).to_vec();
    Some((body, done_d.code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    const C_BEL: &[u8] = b"\x1b]133;C\x07";
    const C_CR_BEL: &[u8] = b"\x1b]133;C;\r\x07";
    const K_BASH_TAIL: &[u8] =
        b"\x1b]1337;RemoteHost=me@host\x07\x1b]1337;CurrentDir=/tmp\x07\x1b[?2004h";

    fn c_aid(id: &str) -> Vec<u8> {
        format!("\x1b]133;C;aid={id}\r\x07").into_bytes()
    }
    fn d_bel(code: i32) -> Vec<u8> {
        format!("\x1b]133;D;{code}\x07").into_bytes()
    }
    fn d_st(code: i32) -> Vec<u8> {
        format!("\x1b]133;D;{code}\x1b\\").into_bytes()
    }
    fn d_aid(code: i32, id: &str) -> Vec<u8> {
        format!("\x1b]133;D;{code};aid={id}\x07").into_bytes()
    }
    fn eol_dance(glyph: &str) -> Vec<u8> {
        format!(
            "\x1b[1m\x1b[7m{glyph}\x1b[27m\x1b[1m\x1b[0m{}\r \r",
            " ".repeat(40)
        )
        .into_bytes()
    }
    fn fish_lead(cmdline: &str) -> Vec<u8> {
        format!("\x1b]0;{cmdline} /tmp\x1b\\\x1b[m\r").into_bytes()
    }
    fn concat(parts: &[&[u8]]) -> Vec<u8> {
        parts.iter().flat_map(|p| p.iter().copied()).collect()
    }

    #[test]
    fn basic_framing_and_exit_codes() {
        let (body, code) =
            extract_osc133(&concat(&[b"in", C_BEL, b"HELLO\r\n", &d_bel(0)])).unwrap();
        assert_eq!(body, b"HELLO\r\n");
        assert_eq!(code, 0);

        let (_, code) = extract_osc133(&concat(&[C_BEL, b"boom\r\n", &d_bel(137)])).unwrap();
        assert_eq!(code, 137);

        let (body, code) = extract_osc133(&concat(&[C_BEL, b"out\r\n", &d_st(2)])).unwrap();
        assert_eq!(body, b"out\r\n");
        assert_eq!(code, 2);

        let (body, code) = extract_osc133(&concat(&[C_BEL, b"x\r\n\x1b]133;D\x07"])).unwrap();
        assert_eq!(body, b"x\r\n");
        assert_eq!(code, -1);

        assert!(extract_osc133(&concat(&[C_BEL, b"partial"])).is_none());
        assert!(extract_osc133(b"noise\x1b]133;D;0\x07").is_none());
    }

    #[test]
    fn cleans_each_shells_prompt_prep() {
        let (body, code) =
            extract_osc133(&concat(&[C_CR_BEL, b"hello\r\n", K_BASH_TAIL, &d_bel(0)])).unwrap();
        assert_eq!(body, b"hello\r\n");
        assert_eq!(code, 0);

        let (body, _) =
            extract_osc133(&concat(&[C_CR_BEL, b"foo", K_BASH_TAIL, &d_bel(0)])).unwrap();
        assert_eq!(body, b"foo");

        let (body, code) =
            extract_osc133(&concat(&[C_BEL, b"hi\r\n", &eol_dance("%"), &d_bel(0)])).unwrap();
        assert_eq!(body, b"hi\r\n");
        assert_eq!(code, 0);

        let (body, code) =
            extract_osc133(&concat(&[C_BEL, b"hi\r\n", &eol_dance("@"), &d_bel(0)])).unwrap();
        assert_eq!(body, b"hi\r\n");
        assert_eq!(code, 0);

        // Fish's default `fish_prompt_eol_mark` is the 3-byte UTF-8 glyph `⏎`.
        let (body, code) = extract_osc133(&concat(&[
            C_BEL,
            b"hello",
            &eol_dance("\u{23ce}"),
            &d_bel(0),
        ]))
        .unwrap();
        assert_eq!(body, b"hello");
        assert_eq!(code, 0);

        // Invalid trailing non-UTF-8 bytes must not be split or eaten.
        let invalid_dance = b"hello\x1b[7m\xff\x1b[0m    \r \r";
        let (body, code) = extract_osc133(&concat(&[C_BEL, invalid_dance, &d_bel(0)])).unwrap();
        assert_eq!(body, invalid_dance);
        assert_eq!(code, 0);

        let (body, code) = extract_osc133(&concat(&[C_CR_BEL, b"hello\r\n", &d_bel(0)])).unwrap();
        assert_eq!(body, b"hello\r\n");
        assert_eq!(code, 0);

        let (body, code) = extract_osc133(&concat(&[
            &c_aid("a1"),
            &fish_lead("sh -c 'exit 7'"),
            &d_st(7),
        ]))
        .unwrap();
        assert_eq!(body, b"");
        assert_eq!(code, 7);

        let (body, _) = extract_osc133(&concat(&[
            &c_aid("a2"),
            &fish_lead("echo hi"),
            b"hi\r\n",
            &eol_dance("%"),
            &d_st(0),
        ]))
        .unwrap();
        assert_eq!(body, b"hi\r\n");

        let (body, code) = extract_osc133(&concat(&[
            &c_aid("e5"),
            &fish_lead("echo hi"),
            b"hi\r\n",
            &d_aid(0, "e5"),
        ]))
        .unwrap();
        assert_eq!(body, b"hi\r\n");
        assert_eq!(code, 0);

        let (body, code) = extract_osc133(&concat(&[
            C_CR_BEL,
            b"out\r\n",
            &d_bel(0),
            b"\x1b]133;A\x07\x1b]133;D;0\x07",
        ]))
        .unwrap();
        assert_eq!(body, b"out\r\n");
        assert_eq!(code, 0);
    }

    #[test]
    fn preserves_real_output_that_looks_prep_like() {
        let (body, _) =
            extract_osc133(&concat(&[C_BEL, b"done 50%", &eol_dance("%"), &d_bel(0)])).unwrap();
        assert_eq!(body, b"done 50%");

        let (body, _) =
            extract_osc133(&concat(&[C_BEL, b"C#\r\n", &eol_dance("%"), &d_bel(0)])).unwrap();
        assert_eq!(body, b"C#\r\n");

        let (body, _) =
            extract_osc133(&concat(&[C_BEL, b"a%   ", &eol_dance("%"), &d_bel(0)])).unwrap();
        assert_eq!(body, b"a%   ");

        let (body, _) =
            extract_osc133(&concat(&[C_BEL, b"\x1b[31mred\x1b[0m", &d_bel(0)])).unwrap();
        assert_eq!(body, b"\x1b[31mred\x1b[0m");

        let (body, _) = extract_osc133(&concat(&[C_BEL, b"data\x1b]0;t\x07", &d_bel(0)])).unwrap();
        assert_eq!(body, b"data\x1b]0;t\x07");

        let (body, _) = extract_osc133(&concat(&[C_BEL, b"plain\r\n", &d_bel(0)])).unwrap();
        assert_eq!(body, b"plain\r\n");
    }

    #[test]
    fn ignores_orphan_done_marks_from_previous_prompt() {
        let orphan = concat(&[&d_bel(130), b"\x1b]133;A\x07[15:24:43] ~ \x1b]133;B\x07"]);

        let (body, code) =
            extract_osc133(&concat(&[&orphan, C_BEL, b"RECOVERED\r\n", &d_bel(0)])).unwrap();
        assert_eq!(body, b"RECOVERED\r\n");
        assert_eq!(code, 0);

        let (body, code) =
            extract_osc133(&concat(&[&orphan, &orphan, C_BEL, b"out\r\n", &d_bel(3)])).unwrap();
        assert_eq!(body, b"out\r\n");
        assert_eq!(code, 3);

        let (body, code) = extract_osc133(&concat(&[
            &orphan,
            C_BEL,
            b"mine\r\n",
            &d_bel(7),
            b"\x1b]133;A\x07\x1b]133;B\x07",
            &d_bel(0),
        ]))
        .unwrap();
        assert_eq!(body, b"mine\r\n");
        assert_eq!(code, 7);

        assert!(extract_osc133(&orphan).is_none());
        assert!(extract_osc133(&concat(&[&orphan, C_BEL, b"partial"])).is_none());

        let (body, code) = extract_osc133(&concat(&[
            &orphan,
            &c_aid("1"),
            &fish_lead("echo hi"),
            C_BEL,
            b"hi\r\n",
            &d_aid(0, "1"),
        ]))
        .unwrap();
        assert_eq!(body, b"hi\r\n");
        assert_eq!(code, 0);
    }

    #[test]
    fn stays_fast_on_attack_shaped_marks() {
        let begin = Instant::now();
        let abort_shape = concat(&[C_BEL, b"\x1b]133;D;", &vec![b'1'; 8192]]);
        assert!(extract_osc133(&abort_shape).is_none());

        let sgr_wall = b"\x1b[1m".repeat(2048);
        let burn_shape = concat(&[
            C_BEL,
            b"out\r\n",
            &sgr_wall,
            b"X",
            &sgr_wall,
            b"    \rZ\x1b]133;D;0\x07",
        ]);
        assert!(extract_osc133(&burn_shape).is_some());
        assert!(begin.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn preserves_malformed_tails_and_bounds_numeric_statuses() {
        for output in [
            b"hello\r".as_slice(),
            b"hello\r ".as_slice(),
            b"hello\n \r".as_slice(),
        ] {
            let (body, code) = extract_osc133(&concat(&[C_BEL, output, &d_bel(0)])).unwrap();
            assert_eq!(body, output);
            assert_eq!(code, 0);
        }
        let (body, code) = extract_osc133(&concat(&[
            C_BEL,
            b"out\x1b]133;D;",
            &vec![b'9'; 8192],
            b"\x07",
        ]))
        .unwrap();
        assert_eq!(body, b"out");
        assert_eq!(code, -1);
    }

    #[test]
    fn prep_trimming_is_linear_across_adjacent_marks_and_reset_parameters() {
        let start = Instant::now();
        let prep = b"\x1b]1337;x\x07".repeat(20_000);
        let body = concat(&[&prep, b"real output", &prep]);
        assert_eq!(trim_prompt_prep(&body), b"real output");

        let long_reset = concat(&[b"\x1b[", &vec![b'0'; 8192], b"X"]);
        assert_eq!(trim_prompt_prep(&long_reset), long_reset.as_slice());

        let dances = b"x \r".repeat(100_000);
        let body = concat(&[b"\x1b]7;", &dances]);
        assert_eq!(trim_prompt_prep(&body), b"\x1b]7;");
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
