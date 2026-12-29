//! `etctl run` framing detection, caching, command execution, and continuation
//! prompt recovery (Unix only).
//!
//! Ports upstream EternalTerminal `EtctlMain.cpp` (`detectFraming`,
//! `snapshotPrompt`, `runCommand`) including #895's linear OSC 133 parsing and
//! #931's slow-start detection / continuation-guard fixes.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use regex::bytes::Regex;

use crate::etctl_osc133;
use crate::etctl_run_guard::{self, Evidence};
use crate::etctl_wire::{
    decode_read_resp, duration_from_secs, encode_cursor, one_shot, session_head_cursor,
    sleep_interruptible, CTL_READ, CTL_WRITE,
};
use crate::local_control;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RunProfile {
    pub bracket: bool,
    pub osc_read: bool,
    pub uses_status_var: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOverride {
    Auto,
    ForceBracketOsc,
    ForceMark,
}

struct PromptSnapshot {
    cursor: i64,
    paste_on: bool,
}

pub fn framing_cache_path(name: &str) -> Option<PathBuf> {
    if !local_control::valid_name(name) {
        return None;
    }
    Some(
        local_control::control_dir_path()
            .ok()?
            .join(format!("{name}.framing")),
    )
}

fn read_framing_cache(name: &str) -> Option<RunProfile> {
    let path = framing_cache_path(name)?;
    let contents = fs::read_to_string(path).ok()?;
    let mut parts = contents.split_whitespace();
    let b: i32 = parts.next()?.parse().ok()?;
    let o: i32 = parts.next()?.parse().ok()?;
    let s: i32 = parts.next()?.parse().ok()?;
    if b < 0 || o < 0 {
        return None;
    }
    Some(RunProfile {
        bracket: b != 0,
        osc_read: o != 0,
        uses_status_var: s != 0,
    })
}

fn write_framing_cache(name: &str, prof: RunProfile) {
    let Some(path) = framing_cache_path(name) else {
        return;
    };
    if local_control::control_dir().is_err() {
        return;
    }
    let _ = fs::remove_file(&path);
    if let Ok(mut file) = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
    {
        let _ = writeln!(
            file,
            "{} {} {}",
            u8::from(prof.bracket),
            u8::from(prof.osc_read),
            u8::from(prof.uses_status_var)
        );
    }
}

pub fn remove_framing_cache(name: &str) {
    if let Some(path) = framing_cache_path(name) {
        let _ = fs::remove_file(path);
    }
}

fn random_hex_tag() -> String {
    et_core::crypto::random_bytes::<4>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(haystack.len());
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn write_bytes(name: &str, bytes: &[u8]) -> bool {
    one_shot(name, CTL_WRITE, bytes, false).is_some()
}

fn read_scroll<F>(
    name: &str,
    start_cursor: i64,
    timeout_sec: f64,
    interrupted: &AtomicBool,
    mut stop: F,
) -> Vec<u8>
where
    F: FnMut(&[u8], bool) -> bool,
{
    let mut cursor = start_cursor.max(0);
    let mut acc = Vec::new();
    let deadline = Instant::now() + duration_from_secs(timeout_sec);
    while Instant::now() < deadline && !interrupted.load(Ordering::Relaxed) {
        let Some((_, payload)) = one_shot(name, CTL_READ, &encode_cursor(cursor), false) else {
            break;
        };
        let Some(read) = decode_read_resp(&payload) else {
            break;
        };
        let grew = read.next_cursor != cursor;
        cursor = read.next_cursor;
        acc.extend_from_slice(&read.data);
        if stop(&acc, grew) {
            break;
        }
        if !grew {
            sleep_interruptible(Duration::from_millis(40), interrupted);
        }
    }
    acc
}

fn probe_read(
    name: &str,
    framed: &[u8],
    sentinel: &str,
    timeout_sec: f64,
    interrupted: &AtomicBool,
) -> Vec<u8> {
    let start = session_head_cursor(name);
    if !write_bytes(name, framed) {
        return Vec::new();
    }
    let sentinel_bytes = sentinel.as_bytes();
    let mut saw_d = false;
    let mut graced = false;
    let mut until = Instant::now();
    read_scroll(name, start, timeout_sec, interrupted, |acc, _| {
        let now = Instant::now();
        if !saw_d && etctl_osc133::contains_mark(acc, b'D') {
            saw_d = true;
            until = now + Duration::from_millis(400);
        }
        if saw_d {
            return now >= until;
        }
        if !graced && count_non_overlapping(acc, sentinel_bytes) >= 2 {
            graced = true;
            until = now + Duration::from_millis(600);
        }
        graced && now >= until
    })
}

fn count_non_overlapping(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut count = 0;
    let mut pos = 0;
    while pos + needle.len() <= haystack.len() {
        if let Some(rel) = find_subslice(&haystack[pos..], needle) {
            count += 1;
            pos += rel + needle.len();
        } else {
            break;
        }
    }
    count
}

fn read_connect_handshake(name: &str, timeout_sec: f64, interrupted: &AtomicBool) -> Vec<u8> {
    let marker = Regex::new(r"ETCTL_EC=[0-9]*[\r\n]").expect("valid static regex");
    let mut saw_marker = false;
    let mut beat_end = Instant::now();
    read_scroll(name, 0, timeout_sec, interrupted, |acc, grew| {
        let now = Instant::now();
        if !saw_marker && marker.is_match(acc) {
            saw_marker = true;
            beat_end = now + Duration::from_millis(300);
        }
        if saw_marker {
            return !grew || now >= beat_end;
        }
        acc.len() > 65_536
    })
}

fn detect_framing(
    name: &str,
    timeout_sec: f64,
    handshake_wait_sec: f64,
    interrupted: &AtomicBool,
) -> (RunProfile, bool) {
    let answer = Regex::new(r"ETCTL_EC=[0-9]*[\r\n]").expect("valid static regex");
    let answer_digit = Regex::new(r"ETCTL_EC=[0-9]").expect("valid static regex");

    // Primary: deduce everything from the connect handshake already in scrollback.
    {
        let mut acc = read_connect_handshake(name, timeout_sec, interrupted);
        // #931: The preamble's echo without its answer means the shell is still
        // starting (a slow rc file). Wait for the answer rather than typing a probe.
        if !answer.is_match(&acc)
            && find_subslice(&acc, b"ETCTL_EC=").is_some()
            && handshake_wait_sec > timeout_sec
            && !interrupted.load(Ordering::Relaxed)
        {
            acc = read_connect_handshake(name, handshake_wait_sec, interrupted);
        }
        if answer.is_match(&acc) {
            return (
                RunProfile {
                    uses_status_var: answer_digit.is_match(&acc),
                    bracket: find_subslice(&acc, b"\x1b[?2004").is_some(),
                    osc_read: etctl_osc133::contains_mark(&acc, b'D'),
                },
                true,
            );
        }
    }

    if interrupted.load(Ordering::Relaxed) {
        return (RunProfile::default(), false);
    }

    // Fallback: no connect marker. Defang `!` history expansion and send one probe.
    let _ = write_bytes(name, b"set +o histexpand 2>/dev/null\n");
    let sentinel = format!("ETCTL_OSCPROBE_{}", random_hex_tag());
    let probe_cmd = format!("echo \"{sentinel}=$status\"\n");
    let acc = probe_read(
        name,
        probe_cmd.as_bytes(),
        &sentinel,
        timeout_sec,
        interrupted,
    );
    let answered = Regex::new(&format!(r"{sentinel}=[0-9]*[\r\n]")).expect("valid regex");
    let digit = Regex::new(&format!(r"{sentinel}=[0-9]")).expect("valid regex");
    let prof = RunProfile {
        uses_status_var: digit.is_match(&acc),
        bracket: find_subslice(&acc, b"\x1b[?2004").is_some(),
        osc_read: etctl_osc133::contains_mark(&acc, b'D'),
    };
    let conclusive = answered.is_match(&acc);
    (prof, conclusive)
}

fn snapshot_prompt(
    name: &str,
    max_sec: f64,
    quiet_ms: u64,
    await_activity: bool,
    interrupted: &AtomicBool,
) -> PromptSnapshot {
    let head = session_head_cursor(name);
    if head < 0 {
        return PromptSnapshot {
            cursor: 0,
            paste_on: true,
        };
    }
    let mut cursor = if head > 8192 { head - 8192 } else { 0 };
    let mut tail = Vec::new();
    let mut seeded = false;
    let mut saw_activity = false;
    let quiet = Duration::from_millis(quiet_ms);
    let deadline = Instant::now() + duration_from_secs(max_sec);
    let mut quiet_since = Instant::now();
    loop {
        if interrupted.load(Ordering::Relaxed) {
            break;
        }
        let Some((_, payload)) = one_shot(name, CTL_READ, &encode_cursor(cursor), false) else {
            break;
        };
        let Some(read) = decode_read_resp(&payload) else {
            break;
        };
        let grew = read.next_cursor != cursor;
        cursor = read.next_cursor;
        tail.extend_from_slice(&read.data);
        let now = Instant::now();
        if grew && seeded {
            saw_activity = true;
            quiet_since = now;
        } else if now.saturating_duration_since(quiet_since) >= quiet
            && (saw_activity || !await_activity)
        {
            break;
        }
        seeded = true;
        if now >= deadline {
            break;
        }
        sleep_interruptible(Duration::from_millis(20), interrupted);
    }
    let on = rfind_subslice(&tail, b"\x1b[?2004h");
    let off = rfind_subslice(&tail, b"\x1b[?2004l");
    let paste_on = match (on, off) {
        (_, None) => true,
        (Some(on_pos), Some(off_pos)) => on_pos > off_pos,
        (None, Some(_)) => false,
    };
    PromptSnapshot { cursor, paste_on }
}

/// Run a command in a control session, writing its verbatim output to stdout
/// and returning its exit status (or 124 on timeout, 125 on parked continuation
/// prompt, 130 on Ctrl-C, 2 on control I/O error).
pub fn cmd_run(
    name: &str,
    command: &str,
    timeout_sec: f64,
    ovr: RunOverride,
    interrupted: &AtomicBool,
) -> i32 {
    if command
        .bytes()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return 0;
    }

    let prof = match ovr {
        RunOverride::ForceBracketOsc => RunProfile {
            bracket: true,
            osc_read: true,
            uses_status_var: false,
        },
        RunOverride::ForceMark => RunProfile::default(),
        RunOverride::Auto => {
            if let Some(cached) = read_framing_cache(name) {
                cached
            } else {
                let (detected, conclusive) = detect_framing(name, 3.0, timeout_sec, interrupted);
                if interrupted.load(Ordering::Relaxed) {
                    return 130;
                }
                if conclusive {
                    write_framing_cache(name, detected);
                }
                detected
            }
        }
    };

    let osc_read = prof.osc_read;
    let snap = snapshot_prompt(name, 2.0, 60, false, interrupted);
    if interrupted.load(Ordering::Relaxed) {
        return 130;
    }
    let use_bracket = prof.bracket && !command.contains("\x1b[201~") && snap.paste_on;
    let status_var = if prof.uses_status_var {
        "$status"
    } else {
        "$?"
    };

    let tag = random_hex_tag();
    let body_mark = format!("ETCTL_BODY_{tag}");
    let mark = format!("ETCTL_{tag}");

    let mut cursor = snap.cursor.max(0);
    let framed = if use_bracket && osc_read {
        format!("\x1b[200~{command}\x1b[201~\r")
    } else if use_bracket {
        format!("\x1b[200~echo {mark}\n{command}\necho {mark}:{status_var}\x1b[201~\r")
    } else if osc_read {
        format!("eval \"$(cat <<'{body_mark}'\n{command}\n{body_mark}\n)\"\n")
    } else {
        format!(
            "echo {mark}; eval \"$(cat <<'{body_mark}'\n{command}\n{body_mark}\n)\"; echo {mark}:{status_var}\n"
        )
    };

    if !write_bytes(name, framed.as_bytes()) {
        return 2;
    }

    let end_re = Regex::new(&format!(r"{mark}:([0-9]+)\r?\n")).expect("valid marker regex");
    let start_re = Regex::new(&format!(r"{mark}\r?\n")).expect("valid marker regex");
    let exec_start_re =
        Regex::new(&format!(r"(?:[\r\n]|\x07|\x1b\\){mark}\r?\n")).expect("valid marker regex");

    let mut acc = Vec::new();
    let typed_at = Instant::now();
    let deadline = typed_at + duration_from_secs(timeout_sec);
    let mut accepted = false;
    let mut last_data_at = typed_at;

    while Instant::now() < deadline {
        if interrupted.load(Ordering::Relaxed) {
            return 130;
        }
        let Some((_, payload)) = one_shot(name, CTL_READ, &encode_cursor(cursor), false) else {
            return 2;
        };
        let Some(read) = decode_read_resp(&payload) else {
            return 2;
        };
        cursor = read.next_cursor;
        if read.truncated {
            eprintln!(
                "etctl: output outran the session buffer; result discarded (read it with `etctl read` or raise the session's scrollback)"
            );
            return 2;
        }
        if !read.data.is_empty() {
            last_data_at = Instant::now();
            acc.extend_from_slice(&read.data);
        }

        let extracted = if osc_read {
            etctl_osc133::extract_osc133(&acc)
        } else if let Some(caps) = end_re.captures(&acc) {
            let full = caps.get(0).unwrap();
            let code_bytes = caps.get(1).unwrap().as_bytes();
            let code = std::str::from_utf8(code_bytes)
                .ok()
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(0);
            let end_pos = full.start();
            let mut body_start = 0usize;
            for m in start_re.find_iter(&acc) {
                if m.end() <= end_pos {
                    body_start = m.end();
                } else {
                    break;
                }
            }
            Some((acc[body_start..end_pos].to_vec(), code))
        } else {
            None
        };

        if let Some((body, code)) = extracted {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(&body);
            let _ = stdout.flush();
            return code;
        }

        if use_bracket {
            let paste_off = find_subslice(&acc, b"\x1b[?2004l");
            let rearmed =
                paste_off.is_some_and(|off| find_subslice(&acc[off..], b"\x1b[?2004h").is_some());
            if etctl_osc133::contains_mark(&acc, b'C')
                || etctl_osc133::contains_mark(&acc, b'D')
                || (!osc_read && exec_start_re.is_match(&acc))
            {
                accepted = true;
            }
            let now = Instant::now();
            let ev = Evidence {
                accepted,
                rearmed,
                past_fallback_grace: now.saturating_duration_since(typed_at)
                    > Duration::from_millis(2000),
                stream_settled: now.saturating_duration_since(last_data_at)
                    > Duration::from_millis(400),
                osc_read,
            };
            if etctl_run_guard::should_declare_parked(&ev) {
                let _ = write_bytes(name, b"\x03");
                let _ = snapshot_prompt(name, 2.0, 200, true, interrupted);
                eprintln!(
                    "etctl: command looks incomplete (shell parked on a continuation prompt); aborted"
                );
                return 125;
            }
        }
        sleep_interruptible(Duration::from_millis(80), interrupted);
    }

    let looks_parked = use_bracket
        && find_subslice(&acc, b"\x1b[?2004l")
            .is_some_and(|off| find_subslice(&acc[off..], b"\x1b[?2004h").is_some());
    if use_bracket {
        let _ = write_bytes(name, b"\x03");
        let _ = snapshot_prompt(name, 2.0, 200, true, interrupted);
    }
    if looks_parked {
        eprintln!(
            "etctl: no end marker after {timeout_sec:.1}s; the shell looks parked on a continuation prompt (malformed body?)"
        );
    } else {
        eprintln!("etctl: run timed out after {timeout_sec:.1}s");
    }
    124
}
