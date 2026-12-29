//! Control-socket client wire framing for `etctl` (Unix only).
//!
//! Speaks the canonical #819/#820 control frame format:
//! `[1B opcode][4B big-endian length][payload]`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::local_control;
use crate::local_ipc;

pub const CTL_WRITE: u8 = 1;
pub const CTL_RESIZE: u8 = 2;
pub const CTL_READ: u8 = 3;
pub const CTL_INFO: u8 = 4;
pub const CTL_KILL: u8 = 5;
pub const CTL_SNIFF: u8 = 6;
pub const CTL_WRITE_SECRET: u8 = 7;

pub const CTL_ERR: u8 = 65;

/// Upper bound on a single response frame from a control daemon (matches upstream
/// `ControlProtocol.hpp::kMaxFrameBytes`).
const MAX_CTL_RESPONSE: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrollbackRead {
    pub next_cursor: i64,
    pub truncated: bool,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptRecord {
    pub dir: u8,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptRead {
    pub next_cursor: i64,
    pub truncated: bool,
    pub records: Vec<TranscriptRecord>,
}

pub fn encode_cursor(cursor: i64) -> [u8; 8] {
    cursor.to_be_bytes()
}

pub fn decode_read_resp(payload: &[u8]) -> Option<ScrollbackRead> {
    if payload.len() < 9 {
        return None;
    }
    let next_cursor = i64::from_be_bytes(payload[..8].try_into().ok()?);
    let truncated = payload[8] != 0;
    let data = payload[9..].to_vec();
    Some(ScrollbackRead {
        next_cursor,
        truncated,
        data,
    })
}

pub fn decode_transcript_resp(payload: &[u8]) -> Option<TranscriptRead> {
    if payload.len() < 9 {
        return None;
    }
    let next_cursor = i64::from_be_bytes(payload[..8].try_into().ok()?);
    let truncated = payload[8] != 0;
    let mut records = Vec::new();
    let mut offset = 9usize;
    while offset + 5 <= payload.len() {
        let dir = payload[offset];
        let len = u32::from_be_bytes(payload[offset + 1..offset + 5].try_into().ok()?) as usize;
        offset += 5;
        if offset + len > payload.len() {
            break;
        }
        records.push(TranscriptRecord {
            dir,
            bytes: payload[offset..offset + len].to_vec(),
        });
        offset += len;
    }
    Some(TranscriptRead {
        next_cursor,
        truncated,
        records,
    })
}

/// Resolve a session name (`work` -> `~/.et/control/work.sock`) or explicit socket path.
pub fn resolve_socket_path(name_or_path: &str) -> io::Result<PathBuf> {
    let candidate = Path::new(name_or_path);
    if fs::metadata(candidate).is_ok_and(|meta| meta.file_type().is_socket()) {
        return Ok(candidate.to_path_buf());
    }
    if name_or_path.contains('/') {
        return Ok(candidate.to_path_buf());
    }
    if !local_control::valid_name(name_or_path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid control session name '{name_or_path}'"),
        ));
    }
    Ok(local_control::control_dir_path()?.join(format!("{name_or_path}.sock")))
}

/// Connect to a control socket with a bounded timeout and verify same-user peer credentials.
pub fn connect_control(name: &str) -> io::Result<UnixStream> {
    let path = resolve_socket_path(name)?;
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe control socket",
        ));
    }
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.connect_timeout(&socket2::SockAddr::unix(&path)?, local_ipc::TIMEOUT)?;
    let stream: UnixStream = socket.into();
    if !local_ipc::authorized(&stream)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission denied",
        ));
    }
    stream.set_read_timeout(Some(local_ipc::TIMEOUT))?;
    stream.set_write_timeout(Some(local_ipc::TIMEOUT))?;
    Ok(stream)
}

fn read_frame(stream: &mut UnixStream) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
    if len > MAX_CTL_RESPONSE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("control frame too large ({len} bytes)"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok((header[0], payload))
}

/// Send one request frame and read one response frame.
///
/// Prints diagnostics to stderr on failure unless `quiet` is true.
pub fn one_shot(name: &str, opcode: u8, payload: &[u8], quiet: bool) -> Option<(u8, Vec<u8>)> {
    let mut stream = match connect_control(name) {
        Ok(stream) => stream,
        Err(err) => {
            if !quiet {
                if let Some(ended) = local_control::read_tombstone(name) {
                    eprintln!("etctl: session '{name}' ended: {ended}");
                } else {
                    eprintln!("etctl: cannot reach session '{name}' ({err})");
                }
            }
            return None;
        }
    };
    let frame = local_ipc::control_frame(opcode, payload);
    if let Err(err) = stream.write_all(&frame) {
        if !quiet {
            eprintln!("etctl: io error talking to '{name}': {err}");
        }
        return None;
    }
    let (resp_op, resp_payload) = match read_frame(&mut stream) {
        Ok(reply) => reply,
        Err(err) => {
            if !quiet {
                if matches!(err.kind(), io::ErrorKind::UnexpectedEof) {
                    eprintln!("etctl: no response from '{name}'");
                } else {
                    eprintln!("etctl: io error talking to '{name}': {err}");
                }
            }
            return None;
        }
    };
    if resp_op == CTL_ERR {
        if !quiet {
            eprintln!("etctl: {}", String::from_utf8_lossy(&resp_payload));
        }
        return None;
    }
    Some((resp_op, resp_payload))
}

pub fn session_alive(name: &str) -> bool {
    connect_control(name).is_ok()
}

pub fn wait_session_gone(name: &str, secs: f64, interrupted: &AtomicBool) -> bool {
    let deadline = Instant::now() + duration_from_secs(secs);
    while session_alive(name) {
        if interrupted.load(Ordering::Relaxed) || Instant::now() >= deadline {
            return false;
        }
        sleep_interruptible(Duration::from_millis(100), interrupted);
    }
    true
}

pub fn session_info(name: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some((_, payload)) = one_shot(name, CTL_INFO, b"", true) else {
        return map;
    };
    let text = String::from_utf8_lossy(&payload);
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            map.insert(key.to_owned(), value.to_owned());
        }
    }
    map
}

pub fn session_field(name: &str, key: &str) -> i64 {
    let Some((_, payload)) = one_shot(name, CTL_INFO, b"", false) else {
        return -1;
    };
    let prefix = format!("{key}=");
    let text = String::from_utf8_lossy(&payload);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(&prefix) {
            return rest.trim().parse::<i64>().unwrap_or(-1);
        }
    }
    -1
}

pub fn session_head_cursor(name: &str) -> i64 {
    session_field(name, "headCursor")
}

pub fn duration_from_secs(secs: f64) -> Duration {
    if secs.is_finite() && secs > 0.0 {
        Duration::from_secs_f64(secs)
    } else {
        Duration::ZERO
    }
}

pub fn sleep_interruptible(total: Duration, interrupted: &AtomicBool) {
    let deadline = Instant::now() + total;
    while !interrupted.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(Duration::from_millis(25));
        std::thread::sleep(step);
    }
}
