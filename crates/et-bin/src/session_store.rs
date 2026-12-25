//! Named-session files under `~/.et/sessions`.
//!
//! The file format matches EternalTerminal `SessionStore`: one owner-only
//! record per name. Errors never include the passkey or file contents.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use et_cli::client::ClientArgs;
use et_core::proto::{TerminalInfo, TerminalPacketType};
use prost::Message;

use crate::deadline::Deadline;
use crate::error::ClientError;
use crate::initial_connect::{connect_initial_with_intent, Endpoint, ReconnectOutcome};
use crate::resolver::EndpointResolver;

const VERSION: &str = "1";
const MISSING_SESSION: &str = "session not found or ended";
const MAX_TITLE_BYTES: usize = 80;
const MAX_BUFFERED_TITLE_BYTES: usize = 1024;
const TITLE_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

/// Identifies a persisted session record so background title/timestamp updates
/// never overwrite a newer session saved under the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRef<'a> {
    pub name: &'a str,
    pub id: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TitleState {
    Text,
    Escape,
    OscCommand,
    OscCommandEscape,
    OscText,
    OscTextEscape,
}

/// Incremental OSC 0 / OSC 2 terminal window-title parser matching upstream
/// `TitleParser` (`TitleParser.cpp`).
#[derive(Debug)]
pub struct TitleParser {
    state: TitleState,
    command: String,
    title: Vec<u8>,
}

impl Default for TitleParser {
    fn default() -> Self {
        Self {
            state: TitleState::Text,
            command: String::new(),
            title: Vec::new(),
        }
    }
}

impl TitleParser {
    pub fn feed(&mut self, bytes: &[u8]) -> Option<String> {
        let mut latest = None;
        let mut index = 0;
        while index < bytes.len() {
            if self.state == TitleState::Text {
                // Fast-skip plain output with no ESC byte.
                let Some(offset) = memchr::memchr(0x1b, &bytes[index..]) else {
                    break;
                };
                index += offset + 1;
                self.state = TitleState::Escape;
                continue;
            }
            let byte = bytes[index];
            index += 1;
            match self.state {
                TitleState::Text => unreachable!(),
                TitleState::Escape => match byte {
                    b']' => {
                        self.command.clear();
                        self.state = TitleState::OscCommand;
                    }
                    0x1b => {}
                    _ => self.state = TitleState::Text,
                },
                TitleState::OscCommand => match byte {
                    0x07 => self.state = TitleState::Text,
                    0x1b => self.state = TitleState::OscCommandEscape,
                    b';' => {
                        if self.command == "0" || self.command == "2" {
                            self.title.clear();
                            self.state = TitleState::OscText;
                        } else {
                            self.state = TitleState::Text;
                        }
                    }
                    b'0'..=b'9' if self.command.len() < 4 => self.command.push(byte as char),
                    _ => self.state = TitleState::Text,
                },
                TitleState::OscCommandEscape => match byte {
                    b'\\' => self.state = TitleState::Text,
                    b']' => {
                        self.command.clear();
                        self.state = TitleState::OscCommand;
                    }
                    0x1b => {}
                    _ => self.state = TitleState::Text,
                },
                TitleState::OscText => match byte {
                    0x07 => {
                        latest = Some(sanitize_title(&self.title));
                        self.title.clear();
                        self.state = TitleState::Text;
                    }
                    0x1b => self.state = TitleState::OscTextEscape,
                    other => {
                        if self.title.len() < MAX_BUFFERED_TITLE_BYTES {
                            self.title.push(other);
                        }
                    }
                },
                TitleState::OscTextEscape => match byte {
                    b'\\' => {
                        latest = Some(sanitize_title(&self.title));
                        self.title.clear();
                        self.state = TitleState::Text;
                    }
                    b']' => {
                        self.command.clear();
                        self.title.clear();
                        self.state = TitleState::OscCommand;
                    }
                    0x1b => {}
                    _ => {
                        self.title.clear();
                        self.state = TitleState::Text;
                    }
                },
            }
        }
        latest
    }
}

fn sanitize_title(raw: &[u8]) -> String {
    let mut out = String::new();
    let mut slice = raw;
    while !slice.is_empty() {
        match std::str::from_utf8(slice) {
            Ok(valid) => {
                let _ = append_sanitized_str(&mut out, valid);
                break;
            }
            Err(error) => {
                let (valid, rest) = slice.split_at(error.valid_up_to());
                if !valid.is_empty() {
                    if let Ok(valid) = std::str::from_utf8(valid) {
                        if !append_sanitized_str(&mut out, valid) {
                            break;
                        }
                    }
                }
                let skip = error.error_len().unwrap_or(rest.len());
                slice = &rest[skip..];
            }
        }
    }
    out
}

fn append_sanitized_str(out: &mut String, text: &str) -> bool {
    for ch in text.chars() {
        let code = ch as u32;
        // Strip C0 controls, DEL, and C1 controls.
        if code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code) {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_TITLE_BYTES {
            return false;
        }
        out.push(ch);
    }
    true
}

/// Throttled session-title observer attached to active terminal loops.
pub struct TitleTracker {
    name: String,
    id: String,
    parser: TitleParser,
    last_persisted: Option<String>,
    pending: Option<String>,
    last_write: Option<Instant>,
}

impl TitleTracker {
    pub fn new(name: &str, id: &str) -> Self {
        Self {
            name: name.to_owned(),
            id: id.to_owned(),
            parser: TitleParser::default(),
            last_persisted: None,
            pending: None,
            last_write: None,
        }
    }

    pub fn observe(&mut self, bytes: &[u8]) {
        let Some(title) = self.parser.feed(bytes) else {
            return;
        };
        if self.last_persisted.as_deref() == Some(title.as_str()) {
            self.pending = None;
            return;
        }
        self.pending = Some(title);
        self.tick();
    }

    pub fn tick(&mut self) {
        if self.pending.is_none() {
            return;
        }
        if self
            .last_write
            .is_some_and(|written| written.elapsed() < TITLE_FLUSH_INTERVAL)
        {
            return;
        }
        self.flush();
    }

    #[cfg(unix)]
    pub fn next_flush_at(&self) -> Option<Instant> {
        self.pending.as_ref()?;
        Some(
            self.last_write
                .map_or_else(Instant::now, |written| written + TITLE_FLUSH_INTERVAL),
        )
    }

    pub fn flush(&mut self) {
        let Some(title) = self.pending.take() else {
            return;
        };
        if self.last_persisted.as_deref() == Some(title.as_str()) {
            return;
        }
        if update_session_title(&self.name, &self.id, &title) {
            self.last_persisted = Some(title);
            self.last_write = Some(Instant::now());
        }
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

fn utc_date_yyyymmdd(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    // Howard Hinnant's civil_from_days (days since 1970-01-01).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}")
}

/// Generate a default session name (`YYYYMMDD-xxxx`) avoiding collisions with
/// existing records in `~/.et/sessions`, matching upstream `makeDefaultSessionName`.
pub fn make_default_session_name() -> String {
    let directory = sessions_dir().ok();
    make_default_session_name_in(directory.as_deref(), now_unix_secs())
}

fn make_default_session_name_in(directory: Option<&Path>, unix_secs: i64) -> String {
    let prefix = utc_date_yyyymmdd(unix_secs);
    let mut candidate = String::new();
    for _ in 0..16 {
        let (id, _) = et_core::keys::gen_id_passkey();
        candidate = format!("{prefix}-{}", &id[..4]);
        let Some(directory) = directory else {
            return candidate;
        };
        if fs::symlink_metadata(directory.join(&candidate))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return candidate;
        }
    }
    candidate
}

#[cfg(unix)]
pub fn load_for(
    name: &str,
    host: &str,
    port: u16,
    user: Option<&str>,
) -> Result<Option<SavedSession>, ClientError> {
    if !valid_name(name) {
        return Err(ClientError::Terminal("invalid session name".to_owned()));
    }
    let directory = sessions_dir().map_err(ClientError::Terminal)?;
    if !directory.exists() {
        return Ok(None);
    }
    let _lock = crate::local_ipc::lock_directory(&directory)
        .map_err(|e| ClientError::Terminal(e.to_string()))?;
    let path = directory.join(name);
    match fs::symlink_metadata(path) {
        Ok(_) => {
            let saved = load(name).map_err(ClientError::Terminal)?;
            if saved.host != host
                || saved.port != port
                || user.is_none()
                || saved.user.as_deref() != user
            {
                return Err(ClientError::Terminal(format!(
                    "session {name} belongs to a different destination; use --attach or a different --name"
                )));
            }
            Ok(Some(saved))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(ClientError::Terminal(error.to_string())),
    }
}

pub fn remove_if_matches(name: &str, id: &str) -> Result<bool, ClientError> {
    if !valid_name(name) {
        return Err(ClientError::Terminal("invalid session name".to_owned()));
    }
    let directory = sessions_dir().map_err(ClientError::Terminal)?;
    if !directory.exists() {
        return Ok(false);
    }
    #[cfg(unix)]
    let _lock = crate::local_ipc::lock_directory(&directory)
        .map_err(|e| ClientError::Terminal(e.to_string()))?;
    let path = directory.join(name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(ClientError::Terminal(error.to_string())),
        Ok(_) => {}
    }
    // A different client may have saved a new session under this name while
    // this transport was running. Never delete that replacement's credentials.
    let saved = load(name).map_err(ClientError::Terminal)?;
    if saved.id == id {
        match fs::remove_file(path) {
            Ok(()) => return Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(ClientError::Terminal(error.to_string())),
        }
    }
    Ok(false)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSession {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub id: String,
    pub passkey: String,
    pub saved_at: i64,
    pub last_seen_at: i64,
    pub title: String,
}

pub fn format_last_seen(last_seen_at: i64, now: i64) -> String {
    let age = now.saturating_sub(last_seen_at).max(0);
    if age <= 30 {
        "now".to_owned()
    } else if age < 60 {
        format!("{age}s ago")
    } else if age < 3600 {
        format!("{}m ago", age / 60)
    } else if age < 86_400 {
        format!("{}h ago", age / 3600)
    } else {
        format!("{}d ago", age / 86_400)
    }
}

pub fn display_title(title: &str) -> String {
    const MAX_DISPLAY_BYTES: usize = 32;
    const ELLIPSIS: &str = "\u{2026}";
    if title.is_empty() {
        return "-".to_owned();
    }
    if title.len() <= MAX_DISPLAY_BYTES {
        return title.to_owned();
    }
    let limit = MAX_DISPLAY_BYTES - ELLIPSIS.len();
    let mut end = 0;
    for (idx, ch) in title.char_indices() {
        if idx + ch.len_utf8() > limit {
            break;
        }
        end = idx + ch.len_utf8();
    }
    format!("{}{ELLIPSIS}", &title[..end])
}

fn format_sessions_table(sessions: &[SavedSession], now: i64) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<24} {:<34} {:<24} {:<8} LAST SEEN",
        "NAME", "TITLE", "HOST", "PORT"
    );
    for session in sessions {
        let _ = writeln!(
            out,
            "{:<24} {:<34} {:<24} {:<8} {}",
            session.name,
            display_title(&session.title),
            session.host,
            session.port,
            format_last_seen(session.last_seen_at, now),
        );
    }
    out
}

pub fn print_sessions() -> Result<i32, ClientError> {
    let sessions = list().map_err(ClientError::Terminal)?;
    if sessions.is_empty() {
        println!("No saved sessions.");
        return Ok(0);
    }
    print!("{}", format_sessions_table(&sessions, now_unix_secs()));
    Ok(0)
}

pub fn save_direct(
    name: &str,
    host: &str,
    port: u16,
    user: Option<&str>,
    id: &str,
    passkey: &str,
) -> Result<(), ClientError> {
    if !valid_name(name) {
        return Err(ClientError::Terminal(
            "session name must be 1-63 characters of [A-Za-z0-9._-] and start alphanumeric"
                .to_owned(),
        ));
    }
    let saved_at = now_unix_secs();
    let session = SavedSession {
        name: name.to_owned(),
        host: host.to_owned(),
        port,
        user: user.map(str::to_owned),
        id: id.to_owned(),
        passkey: passkey.to_owned(),
        saved_at,
        last_seen_at: saved_at,
        title: String::new(),
    };
    save(&session).map_err(ClientError::Terminal)
}

/// Update `savedat` (and file mtime) on connect or reconnect, only if the
/// record still belongs to `id`.
pub fn touch_session(name: &str, id: &str) -> bool {
    if !valid_name(name) {
        return false;
    }
    let Ok(directory) = sessions_dir() else {
        return false;
    };
    if !directory.exists() {
        return false;
    }
    #[cfg(unix)]
    let Ok(_lock) = crate::local_ipc::lock_directory(&directory) else {
        return false;
    };
    let Ok(mut session) = load_from_dir(&directory, name) else {
        return false;
    };
    if session.id != id {
        return false;
    }
    let now = now_unix_secs();
    session.saved_at = now;
    session.last_seen_at = now;
    save_locked(&directory, &session).is_ok()
}

/// Persist an updated window `title` for a saved session if its `id` still matches.
pub fn update_session_title(name: &str, id: &str, title: &str) -> bool {
    if !valid_name(name) {
        return false;
    }
    let sanitized = sanitize_title(title.as_bytes());
    let Ok(directory) = sessions_dir() else {
        return false;
    };
    if !directory.exists() {
        return false;
    }
    #[cfg(unix)]
    let Ok(_lock) = crate::local_ipc::lock_directory(&directory) else {
        return false;
    };
    let Ok(mut session) = load_from_dir(&directory, name) else {
        return false;
    };
    if session.id != id {
        return false;
    }
    if session.title == sanitized {
        return true;
    }
    session.title = sanitized;
    save_locked(&directory, &session).is_ok()
}

fn format_candidate_lines(sessions: &[SavedSession]) -> String {
    let mut out = String::new();
    for session in sessions {
        let _ = write!(
            out,
            "\n  {} [{}] ({}:{})",
            session.name,
            display_title(&session.title),
            session.host,
            session.port
        );
    }
    out
}

/// Resolve a `--attach` / `--kill` query: exact name wins; otherwise perform
/// case-insensitive substring matching against saved session names and titles.
fn resolve_saved_session(query: &str) -> Result<SavedSession, String> {
    let sessions = list()?;
    if let Some(exact) = sessions.iter().find(|session| session.name == query) {
        return Ok(exact.clone());
    }
    if !query.is_empty() {
        let needle = query.to_lowercase();
        let matches: Vec<SavedSession> = sessions
            .iter()
            .filter(|session| {
                session.name.to_lowercase().contains(&needle)
                    || session.title.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect();
        if matches.len() == 1 {
            return Ok(matches.into_iter().next().unwrap());
        }
        if matches.len() > 1 {
            return Err(format!(
                "multiple saved sessions match '{query}':{}",
                format_candidate_lines(&matches)
            ));
        }
    }
    if sessions.is_empty() {
        return Err(MISSING_SESSION.to_owned());
    }
    Err(format!(
        "{MISSING_SESSION}: '{query}'\nAvailable sessions:{}",
        format_candidate_lines(&sessions)
    ))
}

pub fn attach(
    query: &str,
    args: &ClientArgs,
    resolver: &dyn EndpointResolver,
    deadline: Deadline,
) -> Result<i32, ClientError> {
    if args.forward_x11 {
        return Err(ClientError::Terminal(
            "X11 forwarding requires a new ET session".to_owned(),
        ));
    }
    let saved = resolve_saved_session(query).map_err(ClientError::Terminal)?;
    let name = saved.name.clone();
    let id = saved.id.clone();
    match attach_saved(saved, args, resolver, deadline) {
        Err(ClientError::ServerInvalidKey(message)) if registration_missing(message.as_deref()) => {
            forget_ended(&name, &id);
            Err(ClientError::Terminal(MISSING_SESSION.to_owned()))
        }
        result => result,
    }
}

/// The server no longer has this client, so a saved name must not stay listed.
pub fn forget_ended(name: &str, id: &str) {
    if let Err(error) = remove_if_matches(name, id) {
        eprintln!("et: could not clean up saved session: {error}");
    }
}

fn registration_missing(message: Option<&str>) -> bool {
    message.is_some_and(|message| {
        let message = message.to_ascii_lowercase();
        message.contains("not registered") || message.contains("registration disconnected")
    })
}

pub fn attach_saved(
    saved: SavedSession,
    args: &ClientArgs,
    resolver: &dyn EndpointResolver,
    deadline: Deadline,
) -> Result<i32, ClientError> {
    if args.forward_x11 {
        return Err(ClientError::Terminal(
            "X11 forwarding requires a new ET session".to_owned(),
        ));
    }
    #[cfg(unix)]
    let local_session = crate::local_session::prepare(args)?;
    let reconnect_timeout = {
        #[cfg(unix)]
        {
            if local_session.is_some() {
                2
            } else {
                10
            }
        }
        #[cfg(windows)]
        {
            10
        }
    };
    let endpoint = Endpoint {
        host: saved.host.clone(),
        port: saved.port,
    };
    let credentials = crate::bootstrap::Credentials {
        id: saved.id.clone(),
        passkey: saved.passkey.clone(),
    };
    let mut payload = et_core::proto::InitialPayload {
        supports_exit_status: Some(true),
        disconnect_timeout_seconds: args.disconnect_timeout_seconds(),
        ..Default::default()
    };
    payload.jumphost = Some(false);
    let connection =
        connect_initial_with_intent(&endpoint, &credentials, &payload, resolver, deadline, true)?;
    let _ = touch_session(&saved.name, &saved.id);
    #[cfg(unix)]
    crate::local_daemon::detach().map_err(|e| ClientError::Terminal(e.to_string()))?;
    let agent_forward = crate::agent_forward::AgentForward::attach(&credentials.id)?;
    #[cfg(unix)]
    let (forwarder, _) = et_net::forward::Forwarder::start_with_origins_deadline_inline(
        Vec::new(),
        deadline.expires_at(),
        std::sync::Arc::new(et_net::forward::SystemForwardResolver),
    )
    .map_err(|error| ClientError::Terminal(error.to_string()))?;
    #[cfg(not(unix))]
    let (forwarder, _) = et_net::forward::Forwarder::start_with_origins_deadline(
        Vec::new(),
        deadline.expires_at(),
        std::sync::Arc::new(et_net::forward::SystemForwardResolver),
    )
    .map_err(|error| ClientError::Terminal(error.to_string()))?;
    agent_forward.replay(&forwarder)?;
    let touch_name = saved.name.clone();
    let touch_id = saved.id.clone();
    let reconnect_session = |connection: &mut et_net::connection::Connection| {
        let outcome = crate::initial_connect::reconnect(
            connection,
            &endpoint,
            &credentials,
            resolver,
            crate::deadline::Deadline::after(std::time::Duration::from_secs(reconnect_timeout)),
        )?;
        let outcome = agent_forward.reconnected(outcome)?;
        if outcome == ReconnectOutcome::Recovered {
            let _ = touch_session(&touch_name, &touch_id);
        }
        Ok(outcome)
    };
    let session_ref = Some(SessionRef {
        name: &saved.name,
        id: &saved.id,
    });
    #[cfg(unix)]
    if let Some(prepared) = local_session {
        let mut adopted = args.clone();
        adopted.command = None;
        adopted.host = Some(saved.host.clone());
        return crate::local_session::run(
            connection,
            &adopted,
            &credentials.id,
            session_ref,
            prepared,
            forwarder,
            reconnect_session,
        );
    }
    #[cfg(unix)]
    crate::local_daemon::ready().map_err(|e| ClientError::Terminal(e.to_string()))?;
    let finish = crate::client_terminal::run(
        connection,
        crate::client_terminal::TerminalOptions {
            command: None,
            no_exit: args.no_exit,
            keepalive: args.keepalive,
            flow_control: args.flow_control,
            terminal_enabled: !args.no_terminal,
            lines: crate::client_terminal::RemoteLines::Posix,
            connection_name: &saved.name,
            close_on_hangup: args.close_on_hangup,
            no_pty: false,
            stdio_forward: false,
            // A saved-session attach reconnects once, without the retry
            // wait, so it never keeps input.
            reconnect_input: &crate::client_terminal::ReconnectInput::default(),
            session: session_ref,
        },
        forwarder,
        reconnect_session,
    )?;
    if finish.remote_ended {
        forget_ended(&saved.name, &saved.id);
    }
    Ok(finish.code)
}

pub fn kill(
    query: &str,
    resolver: &dyn EndpointResolver,
    deadline: Deadline,
) -> Result<i32, ClientError> {
    let saved = resolve_saved_session(query).map_err(ClientError::Terminal)?;
    let session_name = saved.name.clone();
    let endpoint = Endpoint {
        host: saved.host.clone(),
        port: saved.port,
    };
    let credentials = crate::bootstrap::Credentials {
        id: saved.id,
        passkey: saved.passkey,
    };
    let payload = et_core::proto::InitialPayload {
        supports_exit_status: Some(true),
        ..Default::default()
    };
    let mut connection = match connect_initial_with_intent(
        &endpoint,
        &credentials,
        &payload,
        resolver,
        deadline,
        true,
    ) {
        Ok(connection) => connection,
        Err(ClientError::ServerInvalidKey(_)) => {
            forget_ended(&session_name, &credentials.id);
            return Ok(0);
        }
        Err(error) => return Err(error),
    };
    let info = TerminalInfo {
        id: Some(credentials.id.clone()),
        command: Some(et_core::proto::terminal_info::Command::KillSession as i32),
        commandversion: Some(et_core::SESSION_KILL_COMMAND_VERSION),
        ..Default::default()
    };
    connection
        .write_packet_live(
            TerminalPacketType::TerminalInfo as u8,
            &info.encode_to_vec(),
        )
        .map_err(ClientError::Transport)?;
    loop {
        if deadline.remaining().is_none() {
            return Err(ClientError::BootstrapTimeout(
                "waiting for the session kill acknowledgement",
            ));
        }
        let packet = connection.read_packet().map_err(ClientError::Transport)?;
        if packet.header() == TerminalPacketType::KeepAlive as u8
            && packet.payload() == et_core::SESSION_KILL_ACK.as_bytes()
        {
            forget_ended(&session_name, &credentials.id);
            return Ok(0);
        }
    }
}

pub(crate) fn list() -> Result<Vec<SavedSession>, String> {
    let directory = sessions_dir()?;
    if !directory.exists() {
        return Ok(Vec::new());
    }
    verify_dir(directory.parent().unwrap_or(directory.as_path()), true)?;
    verify_dir(&directory, true)?;
    let mut sessions = Vec::new();
    for entry in fs::read_dir(&directory).map_err(|_| "could not list sessions".to_owned())? {
        let entry = entry.map_err(|_| "could not list sessions".to_owned())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !valid_name(&name) {
            continue;
        }
        if let Ok(session) = load(&name) {
            sessions.push(session);
        }
    }
    sessions.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(sessions)
}

fn save(session: &SavedSession) -> Result<(), String> {
    if !valid_name(&session.name) {
        return Err("session name is invalid".to_owned());
    }
    let directory = sessions_dir()?;
    let home = home_dir()?;
    if !home.exists() {
        fs::create_dir_all(&home)
            .map_err(|_| "could not create the session directory".to_owned())?;
    }
    ensure_private_dir(
        directory
            .parent()
            .ok_or_else(|| "session directory is invalid".to_owned())?,
    )?;
    ensure_private_dir(&directory)?;
    #[cfg(unix)]
    let _lock = crate::local_ipc::lock_directory(&directory)
        .map_err(|_| "could not lock the session directory".to_owned())?;
    save_locked(&directory, session)
}

fn save_locked(directory: &Path, session: &SavedSession) -> Result<(), String> {
    if !printable_field(&session.host)
        || !printable_field(&session.id)
        || !printable_field(&session.passkey)
        || session
            .user
            .as_deref()
            .is_some_and(|user| !printable_field(user))
        || session.title.contains(['\r', '\n'])
    {
        return Err("session file is invalid".to_owned());
    }
    let path = directory.join(&session.name);
    if path.exists() && !private_file(&path).unwrap_or(false) {
        return Err("could not store the session file".to_owned());
    }
    let nonce = et_core::crypto::random_bytes::<4>();
    let temporary = directory.join(format!(
        ".{}.{:02x}{:02x}{:02x}{:02x}.tmp",
        session.name, nonce[0], nonce[1], nonce[2], nonce[3]
    ));
    let body = format!(
        "version={VERSION}\nname={}\nhost={}\nport={}\nid={}\npasskey={}\nsavedat={}\ntitle={}\nuser={}\n",
        session.name,
        session.host,
        session.port,
        session.id,
        session.passkey,
        session.saved_at,
        session.title,
        session.user.as_deref().unwrap_or("")
    );
    if let Err(error) = write_private(&temporary, body.as_bytes()) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    if fs::rename(&temporary, &path).is_err() {
        let _ = fs::remove_file(&temporary);
        return Err("could not store the session file".to_owned());
    }
    set_private_file(&path)?;
    Ok(())
}

fn printable_field(value: &str) -> bool {
    !value.is_empty() && !value.contains(['\r', '\n'])
}

pub(crate) fn load(name: &str) -> Result<SavedSession, String> {
    let directory = sessions_dir()?;
    load_from_dir(&directory, name)
}

fn load_from_dir(directory: &Path, name: &str) -> Result<SavedSession, String> {
    if !valid_name(name) {
        return Err("session name is invalid".to_owned());
    }
    let path = directory.join(name);
    let (contents, mtime) = read_private(&path)?;
    let mut session = parse_session(name, &contents)?;
    if let Some(last_seen) = mtime.filter(|&value| value > 0) {
        session.last_seen_at = session.saved_at.max(last_seen);
    }
    Ok(session)
}

fn parse_session(name: &str, contents: &str) -> Result<SavedSession, String> {
    let mut fields = std::collections::BTreeMap::new();
    for line in contents.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return Err("session file is invalid".to_owned());
        };
        if value.contains(['\r', '\n']) {
            return Err("session file is invalid".to_owned());
        }
        fields.insert(key.to_owned(), value.to_owned());
    }
    if fields.get("version").map(String::as_str) != Some(VERSION) {
        return Err("session file is invalid".to_owned());
    }
    if fields.get("name").map(String::as_str) != Some(name) {
        return Err("session file is invalid".to_owned());
    }
    let host = fields
        .get("host")
        .cloned()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| "session file is invalid".to_owned())?;
    let port = fields
        .get("port")
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| "session file is invalid".to_owned())?;
    let id = fields
        .get("id")
        .cloned()
        .ok_or_else(|| "session file is invalid".to_owned())?;
    let passkey = fields
        .get("passkey")
        .cloned()
        .ok_or_else(|| "session file is invalid".to_owned())?;
    let saved_at = fields
        .get("savedat")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let title = fields.get("title").cloned().unwrap_or_default();
    Ok(SavedSession {
        name: name.to_owned(),
        host,
        port,
        user: fields.get("user").filter(|user| !user.is_empty()).cloned(),
        id,
        passkey,
        saved_at,
        last_seen_at: saved_at,
        title,
    })
}

fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && name.len() <= 63
}

fn home_dir() -> Result<PathBuf, String> {
    if let Some(home) = std::env::var_os("HOME").filter(|home| !home.is_empty()) {
        return Ok(PathBuf::from(home));
    }
    if let Some(home) = std::env::var_os("USERPROFILE").filter(|home| !home.is_empty()) {
        return Ok(PathBuf::from(home));
    }
    Err("could not determine the user home directory".to_owned())
}

pub(crate) fn sessions_dir() -> Result<PathBuf, String> {
    Ok(home_dir()?.join(".et").join("sessions"))
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    if !path.exists() {
        fs::create_dir(path).map_err(|_| "could not create the session directory".to_owned())?;
    }
    set_private_dir(path)?;
    verify_dir(path, false)
}

fn verify_dir(path: &Path, allow_missing: bool) -> Result<(), String> {
    if !path.exists() {
        if allow_missing {
            return Ok(());
        }
        return Err("session directory is missing".to_owned());
    }
    if !path.is_dir() {
        return Err("session directory has unsafe owner or permissions".to_owned());
    }
    if !private_dir(path)? {
        return Err("session directory has unsafe owner or permissions".to_owned());
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        write_private_unix(path, bytes)
    }
    #[cfg(windows)]
    {
        write_private_windows(path, bytes)
    }
}

#[cfg(unix)]
fn write_private_unix(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use rustix::fs::{open, Mode, OFlags};
    let descriptor = open(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| "could not create the session file".to_owned())?;
    let mut file = fs::File::from(descriptor);
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "could not write the session file".to_owned())
}

#[cfg(windows)]
fn write_private_windows(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| "could not create the session file".to_owned())?;
    file.write_all(bytes)
        .map_err(|_| "could not write the session file".to_owned())
}

fn file_mtime_secs(file: &fs::File) -> Option<i64> {
    file.metadata()
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
}

fn read_private(path: &Path) -> Result<(String, Option<i64>), String> {
    #[cfg(unix)]
    {
        read_private_unix(path)
    }
    #[cfg(windows)]
    {
        read_private_windows(path)
    }
}

#[cfg(unix)]
fn read_private_unix(path: &Path) -> Result<(String, Option<i64>), String> {
    use rustix::fs::{fstat, open, FileType, Mode, OFlags};
    let descriptor = match open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::NOENT) => return Err(MISSING_SESSION.to_owned()),
        Err(_) => return Err("could not open the session file".to_owned()),
    };
    let stat = fstat(&descriptor).map_err(|_| "could not inspect the session file".to_owned())?;
    let regular = FileType::from_raw_mode(stat.st_mode).is_file();
    if !regular
        || stat.st_uid != rustix::process::getuid().as_raw()
        || stat.st_mode & 0o077 != 0
        || stat.st_nlink != 1
    {
        return Err("session file has unsafe owner or permissions".to_owned());
    }
    let mut file = fs::File::from(descriptor);
    let mtime = file_mtime_secs(&file);
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|_| "could not read the session file".to_owned())?;
    if contents.len() > 64 * 1024 {
        return Err("session file is invalid".to_owned());
    }
    Ok((contents, mtime))
}

#[cfg(windows)]
fn read_private_windows(path: &Path) -> Result<(String, Option<i64>), String> {
    if !private_file(path)? {
        return Err("session file has unsafe owner or permissions".to_owned());
    }
    let mut file = fs::File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            MISSING_SESSION.to_owned()
        } else {
            "could not open the session file".to_owned()
        }
    })?;
    let mtime = file_mtime_secs(&file);
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|_| "could not read the session file".to_owned())?;
    if contents.len() > 64 * 1024 {
        return Err("session file is invalid".to_owned());
    }
    Ok((contents, mtime))
}

#[cfg(unix)]
fn set_private_dir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|_| "could not set session directory permissions".to_owned())
}

#[cfg(unix)]
fn set_private_file(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|_| "could not set session file permissions".to_owned())
}

#[cfg(unix)]
fn private_dir(path: &Path) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "could not inspect the session directory".to_owned())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(false);
    }
    Ok(metadata.uid() == rustix::process::getuid().as_raw() && metadata.mode() & 0o077 == 0)
}

#[cfg(unix)]
fn private_file(path: &Path) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| "could not inspect the session file".to_owned())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Ok(false);
    }
    Ok(metadata.uid() == rustix::process::getuid().as_raw()
        && metadata.mode() & 0o077 == 0
        && metadata.nlink() == 1)
}

#[cfg(windows)]
fn set_private_dir(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn set_private_file(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn private_dir(path: &Path) -> Result<bool, String> {
    Ok(path.is_dir())
}

#[cfg(windows)]
fn private_file(path: &Path) -> Result<bool, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(MISSING_SESSION.to_owned());
        }
        Err(_) => return Err("could not inspect the session file".to_owned()),
    };
    Ok(metadata.is_file() && !metadata.file_type().is_symlink())
}

#[cfg(test)]
mod tests {
    use super::*;

    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn missing_session_file_reports_ended() {
        let home = isolated_home();
        assert_eq!(load("missing").unwrap_err(), MISSING_SESSION);
        let sessions = home.directory.join(".et").join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        assert_eq!(load("missing").unwrap_err(), MISSING_SESSION);
    }

    #[cfg(unix)]
    #[test]
    fn other_session_open_errors_stay_generic() {
        let home = isolated_home();
        let sessions = home.directory.join(".et").join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        std::os::unix::fs::symlink("missing-target", sessions.join("work")).unwrap();
        assert_eq!(load("work").unwrap_err(), "could not open the session file");
    }

    #[test]
    fn round_trip_hides_the_passkey_from_errors() {
        let home = isolated_home();
        let session = SavedSession {
            name: "work".to_owned(),
            host: "example.test".to_owned(),
            port: 2022,
            user: Some("alice".to_owned()),
            id: "abcdefghijklmnop".to_owned(),
            passkey: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef".to_owned(),
            saved_at: 10,
            last_seen_at: 10,
            title: "desk".to_owned(),
        };
        save(&session).unwrap();
        let loaded = load("work").unwrap();
        assert_eq!(loaded.host, "example.test");
        assert_eq!(loaded.passkey, session.passkey);
        #[cfg(unix)]
        {
            assert!(load_for("work", "example.test", 2022, Some("alice"))
                .unwrap()
                .is_some());
            assert!(load_for("work", "example.test", 2022, Some("bob")).is_err());
            let mut legacy = session.clone();
            legacy.user = None;
            save(&legacy).unwrap();
            assert!(load("work").unwrap().user.is_none());
            assert!(load_for("work", "example.test", 2022, Some("alice")).is_err());
            assert!(!remove_if_matches("work", "replacement-id").unwrap());
            assert_eq!(load("work").unwrap().id, session.id);
        }
        let _ = fs::write(
            home.directory.join(".et").join("sessions").join("work"),
            b"not a session\nSECRETKEY",
        );
        let error = load("work").unwrap_err();
        assert!(!error.contains("SECRETKEY"));
        assert!(!error.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"));
    }

    #[test]
    fn title_parser_handles_osc_0_and_2_bel_st_splits_sanitization_and_resync() {
        let mut parser = TitleParser::default();
        assert_eq!(parser.feed(b"plain output"), None);
        assert_eq!(
            parser.feed(b"before\x1b]0;build server\x07after"),
            Some("build server".to_owned())
        );
        assert_eq!(
            parser.feed(b"\x1b]2;editor title\x1b\\"),
            Some("editor title".to_owned())
        );
        // Split across chunks.
        assert_eq!(parser.feed(b"\x1b]2;split "), None);
        assert_eq!(parser.feed(b"title\x1b"), None);
        assert_eq!(parser.feed(b"\\"), Some("split title".to_owned()));
        // Non-title OSC codes are ignored.
        assert_eq!(parser.feed(b"\x1b]7;file://host/tmp\x07"), None);
        // Nested ESC ] discards the unfinished OSC and starts a new one.
        assert_eq!(
            parser.feed(b"\x1b]2;abandoned\x1b]0;fresh\x07"),
            Some("fresh".to_owned())
        );
        // Empty title clears.
        assert_eq!(parser.feed(b"\x1b]2;\x07"), Some(String::new()));
        // Strips C0, DEL, C1, and invalid UTF-8 while truncating on char boundary <= 80 bytes.
        let mut noisy = Vec::from(&b"\x1b]0;hi\x01\x7f\xc2\x85\xff"[..]);
        noisy.extend_from_slice("é".repeat(50).as_bytes());
        noisy.push(0x07);
        let cleaned = parser.feed(&noisy).unwrap();
        assert!(cleaned.starts_with("hié"));
        assert!(cleaned.len() <= MAX_TITLE_BYTES);
        assert!(cleaned.is_char_boundary(cleaned.len()));
        assert!(!cleaned.chars().any(|c| c.is_control()));
    }

    #[test]
    fn default_session_name_uses_yyyymmdd_xxxx_and_avoids_collisions() {
        assert_eq!(utc_date_yyyymmdd(0), "19700101");
        assert_eq!(utc_date_yyyymmdd(1_709_164_800), "20240229");
        assert_eq!(utc_date_yyyymmdd(1_740_787_200), "20250301");
        let _home = isolated_home();
        let name = make_default_session_name();
        assert_eq!(name.len(), 13, "{name}");
        assert!(valid_name(&name), "{name}");
        let (date, suffix) = name.split_once('-').unwrap();
        assert_eq!(date.len(), 8);
        assert!(date.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(suffix.len(), 4);
        assert!(suffix.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn touch_and_title_update_preserve_credentials_and_guard_session_id() {
        let _home = isolated_home();
        let session = SavedSession {
            name: "dev".to_owned(),
            host: "dev.example".to_owned(),
            port: 2022,
            user: Some("alice".to_owned()),
            id: "abcdefghijklmnop".to_owned(),
            passkey: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef".to_owned(),
            saved_at: 100,
            last_seen_at: 100,
            title: String::new(),
        };
        save(&session).unwrap();
        assert!(!update_session_title("dev", "wrongid123456789", "hijack"));
        assert_eq!(load("dev").unwrap().title, "");

        assert!(update_session_title("dev", &session.id, "vim\nmain.rs"));
        let updated = load("dev").unwrap();
        assert_eq!(updated.title, "vimmain.rs");
        assert_eq!(updated.host, "dev.example");
        assert_eq!(updated.passkey, session.passkey);
        assert_eq!(updated.saved_at, 100);

        assert!(!touch_session("dev", "wrongid123456789"));
        assert_eq!(load("dev").unwrap().saved_at, 100);

        assert!(touch_session("dev", &session.id));
        let touched = load("dev").unwrap();
        assert!(touched.saved_at > 100);
        assert!(touched.last_seen_at >= touched.saved_at);
        assert_eq!(touched.title, "vimmain.rs");
        assert_eq!(touched.passkey, session.passkey);
    }

    #[test]
    fn resolve_saved_session_supports_exact_fuzzy_ambiguous_and_missing_queries() {
        let _home = isolated_home();
        assert_eq!(
            resolve_saved_session("missing").unwrap_err(),
            MISSING_SESSION
        );

        let alpha = SavedSession {
            name: "alpha".to_owned(),
            host: "a.example".to_owned(),
            port: 2022,
            user: None,
            id: "aaaaaaaaaaaaaaaa".to_owned(),
            passkey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            saved_at: 100,
            last_seen_at: 100,
            title: "Build Runner".to_owned(),
        };
        let alpha_two = SavedSession {
            name: "alpha-two".to_owned(),
            host: "b.example".to_owned(),
            port: 2023,
            user: None,
            id: "bbbbbbbbbbbbbbbb".to_owned(),
            passkey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_owned(),
            saved_at: 200,
            last_seen_at: 200,
            title: "Staging Deploy".to_owned(),
        };
        save(&alpha).unwrap();
        save(&alpha_two).unwrap();

        // Exact name beats substring matches.
        assert_eq!(resolve_saved_session("alpha").unwrap().name, "alpha");
        // Case-insensitive substring on title.
        assert_eq!(resolve_saved_session("runner").unwrap().name, "alpha");
        assert_eq!(resolve_saved_session("STAGING").unwrap().name, "alpha-two");
        // Case-insensitive substring on name.
        assert_eq!(resolve_saved_session("TWO").unwrap().name, "alpha-two");
        // Ambiguous query lists candidates.
        let ambiguous = resolve_saved_session("ALP").unwrap_err();
        assert!(
            ambiguous.contains("multiple saved sessions match"),
            "{ambiguous}"
        );
        assert!(ambiguous.contains("alpha"), "{ambiguous}");
        assert!(ambiguous.contains("alpha-two"), "{ambiguous}");
        assert!(ambiguous.contains("Build Runner"), "{ambiguous}");
        // Missing query still contains MISSING_SESSION and lists available candidates.
        let missing = resolve_saved_session("zzz").unwrap_err();
        assert!(missing.contains(MISSING_SESSION), "{missing}");
        assert!(missing.contains("alpha"), "{missing}");
    }

    #[test]
    fn list_table_formats_columns_titles_and_last_seen_ages() {
        assert_eq!(format_last_seen(1000, 1000), "now");
        assert_eq!(format_last_seen(1000, 1030), "now");
        assert_eq!(format_last_seen(1000, 1045), "45s ago");
        assert_eq!(format_last_seen(1000, 1180), "3m ago");
        assert_eq!(format_last_seen(1000, 8200), "2h ago");
        assert_eq!(format_last_seen(1000, 1000 + 2 * 86_400), "2d ago");

        assert_eq!(display_title(""), "-");
        assert_eq!(display_title("short title"), "short title");
        let long_title = "a".repeat(40);
        let displayed = display_title(&long_title);
        assert!(displayed.ends_with('\u{2026}'));
        assert!(displayed.len() <= 32);

        let table = format_sessions_table(
            &[SavedSession {
                name: "20261225-Ab12".to_owned(),
                host: "prod.example".to_owned(),
                port: 2022,
                user: None,
                id: "abcdefghijklmnop".to_owned(),
                passkey: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef".to_owned(),
                saved_at: 1000,
                last_seen_at: 900,
                title: "deploy shell".to_owned(),
            }],
            1020,
        );
        let mut lines = table.lines();
        let header = lines.next().unwrap();
        assert!(
            header.contains("NAME")
                && header.contains("TITLE")
                && header.contains("HOST")
                && header.contains("PORT")
                && header.contains("LAST SEEN"),
            "{header}"
        );
        let row = lines.next().unwrap();
        assert!(row.contains("20261225-Ab12"), "{row}");
        assert!(row.contains("deploy shell"), "{row}");
        assert!(row.contains("prod.example"), "{row}");
        assert!(row.contains("2022"), "{row}");
        assert!(row.contains("2m ago"), "{row}");
    }

    struct IsolatedHome {
        _guard: std::sync::MutexGuard<'static, ()>,
        previous: Option<std::ffi::OsString>,
        directory: PathBuf,
    }

    fn isolated_home() -> IsolatedHome {
        let guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let directory = std::env::temp_dir().join(format!(
            "et-sessions-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let previous = std::env::var_os("HOME");
        std::env::set_var("HOME", &directory);
        IsolatedHome {
            _guard: guard,
            previous,
            directory,
        }
    }

    impl Drop for IsolatedHome {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(home) => std::env::set_var("HOME", home),
                None => std::env::remove_var("HOME"),
            }
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}
