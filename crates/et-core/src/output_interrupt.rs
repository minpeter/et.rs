//! Interrupt recognition and loss-aware filtering of unsent terminal bytes.

pub const FLUSH_THRESHOLD: usize = 64 * 1024;

/// Client input may split a tmux control-mode command across transport packets.
#[derive(Default)]
pub struct InterruptInput {
    carry: Vec<u8>,
    overlong: bool,
}

impl InterruptInput {
    pub fn feed(&mut self, bytes: &[u8]) -> bool {
        let mut interrupt = bytes.iter().any(|byte| matches!(byte, 3 | 26 | 28));
        for &byte in bytes {
            if matches!(byte, b'\n' | b'\r') {
                interrupt |= !self.overlong && command_requests_interrupt(&self.carry);
                self.carry.clear();
                self.overlong = false;
            } else if !self.overlong {
                if self.carry.len() == 4096 {
                    self.carry.clear();
                    self.overlong = true;
                } else {
                    self.carry.push(byte);
                }
            }
        }
        interrupt || (!self.overlong && command_requests_interrupt(&self.carry))
    }
}

fn command_requests_interrupt(bytes: &[u8]) -> bool {
    let Ok(line) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut tokens = line.split_ascii_whitespace();
    if !matches!(tokens.next(), Some("send-keys" | "send")) {
        return false;
    }
    let mut hex = false;
    let mut literal = false;
    while let Some(token) = tokens.next() {
        if let Some(flags) = token.strip_prefix('-') {
            if flags.contains('H') {
                hex = true;
                literal = false;
            } else if flags.contains('l') {
                literal = true;
                hex = false;
            }
            if flags.chars().any(|flag| matches!(flag, 't' | 'c' | 'N')) {
                tokens.next();
            }
            continue;
        }
        if literal {
            continue;
        }
        let number = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"));
        if hex || number.is_some() {
            let number = number.unwrap_or(token);
            if (1..=2).contains(&number.len())
                && matches!(u8::from_str_radix(number, 16), Ok(3 | 26 | 28))
            {
                return true;
            }
        } else if ["C-c", "^C", "C-z", "^Z", "C-\\", "C-|"]
            .iter()
            .any(|key| token.eq_ignore_ascii_case(key))
        {
            return true;
        }
    }
    false
}

const TMUX_DCS: &[u8] = b"\x1bP1000p";

fn is_tmux_control_token(token: &[u8]) -> bool {
    let token = token.strip_prefix(TMUX_DCS).unwrap_or(token);
    matches!(
        token,
        b"%begin"
            | b"%end"
            | b"%error"
            | b"%output"
            | b"%extended-output"
            | b"%exit"
            | b"%layout-change"
            | b"%window-add"
            | b"%window-close"
            | b"%window-renamed"
            | b"%pane-mode-changed"
            | b"%window-pane-changed"
            | b"%unlinked-window-add"
            | b"%unlinked-window-close"
            | b"%unlinked-window-renamed"
            | b"%session-changed"
            | b"%session-renamed"
            | b"%session-window-changed"
            | b"%sessions-changed"
            | b"%client-detached"
            | b"%client-session-changed"
            | b"%subscription-changed"
            | b"%message"
            | b"%config-error"
            | b"%continue"
            | b"%pause"
            | b"%paste-buffer-changed"
            | b"%paste-buffer-deleted"
    )
}

/// Whether a line's first token puts the stream in tmux control mode. `%exit`
/// is tmux's goodbye, so a plain line reading `%exit` stays ordinary output
/// (upstream #900); inside control mode the stream still waits for the ST
/// that follows `%exit`, so an interrupt flush never drops that terminator.
fn arms_control_mode(token: &[u8]) -> bool {
    let token = token.strip_prefix(TMUX_DCS).unwrap_or(token);
    token != b"%exit" && is_tmux_control_token(token)
}

fn line_first_token(line: &[u8]) -> &[u8] {
    let token = line
        .split(|byte| byte.is_ascii_whitespace())
        .next()
        .unwrap_or_default();
    token.strip_prefix(TMUX_DCS).unwrap_or(token)
}

/// State of the prefix already handed to the transport/console writer.
/// Never truncate a line whose prefix a tmux client has already received.
#[derive(Clone, Copy, Default)]
pub struct TerminalStream {
    token: [u8; 32],
    token_len: u8,
    token_done: bool,
    midline: bool,
    control: bool,
    block: bool,
    escape: bool,
}

impl TerminalStream {
    #[inline]
    fn token(&self) -> &[u8] {
        &self.token[..usize::from(self.token_len)]
    }

    #[inline]
    fn clear_token(&mut self) {
        self.token_len = 0;
    }

    #[inline]
    fn push_token(&mut self, byte: u8) {
        let len = usize::from(self.token_len);
        if len < self.token.len() {
            self.token[len] = byte;
            self.token_len += 1;
        }
    }

    fn token_may_be_control(&self) -> bool {
        let token_buf = self.token();
        if token_buf.is_empty() {
            return false;
        }
        if TMUX_DCS.starts_with(token_buf) {
            return true;
        }
        let token = token_buf.strip_prefix(TMUX_DCS).unwrap_or(token_buf);
        token == b"%"
            || (token.starts_with(b"%") && token.get(1).is_some_and(u8::is_ascii_lowercase))
    }

    pub fn may_contain_control(&self, bytes: &[u8]) -> bool {
        if self.control || (!self.token_done && self.token_may_be_control()) {
            return true;
        }
        let tail_start = bytes.len().saturating_sub(3);
        if memchr::memchr2(b'%', b'\x1b', &bytes[tail_start..]).is_some() {
            return true;
        }
        // A `%` before a lowercase letter or `ESC P`, found with SIMD scans:
        // pane floods rarely contain either byte.
        memchr::memchr2_iter(b'%', b'\x1b', bytes).any(|index| {
            let next = bytes.get(index + 1);
            if bytes[index] == b'%' {
                next.is_some_and(u8::is_ascii_lowercase)
            } else {
                next == Some(&b'P')
            }
        })
    }

    pub fn observe(&mut self, bytes: &[u8]) {
        let mut i = 0;
        if !self.control
            && (self.token_done || !self.token_may_be_control())
            && memchr::memchr2(b'%', b'\x1b', bytes).is_none()
        {
            if let Some(last_nl) = memchr::memrchr(b'\n', bytes) {
                self.clear_token();
                self.token_done = false;
                self.midline = false;
                self.escape = false;
                i = last_nl + 1;
            } else if self.token_done || usize::from(self.token_len) >= self.token.len() {
                if !bytes.is_empty() {
                    self.midline = true;
                    self.escape = false;
                }
                return;
            }
        }
        while i < bytes.len() {
            if !self.control && (self.token_done || usize::from(self.token_len) >= self.token.len())
            {
                if let Some(rel) = memchr::memchr(b'\n', &bytes[i..]) {
                    i += rel;
                } else {
                    self.midline = true;
                    self.escape = bytes.last() == Some(&b'\x1b');
                    break;
                }
            }
            let byte = bytes[i];
            i += 1;
            if self.control && !self.block && self.escape && byte == b'\\' {
                self.control = false;
                self.clear_token();
                self.token_done = false;
                self.midline = false;
                self.escape = false;
                continue;
            }
            self.escape = byte == b'\x1b';
            if byte == b'\n' {
                let token_buf = &self.token[..usize::from(self.token_len)];
                let token = token_buf.strip_prefix(TMUX_DCS).unwrap_or(token_buf);
                if arms_control_mode(token) {
                    self.control = true;
                }
                match token {
                    b"%begin" => self.block = true,
                    b"%end" | b"%error" => self.block = false,
                    _ => {}
                }
                self.clear_token();
                self.token_done = false;
                self.midline = false;
            } else {
                self.midline = true;
                if byte.is_ascii_whitespace() {
                    if !self.token_done && arms_control_mode(self.token()) {
                        self.control = true;
                    }
                    self.token_done = true;
                }
                if !self.token_done && usize::from(self.token_len) < self.token.len() {
                    self.push_token(byte);
                    if self.token() == TMUX_DCS {
                        self.control = true;
                        self.clear_token();
                        self.midline = false;
                    }
                }
            }
        }
    }

    /// Filter a contiguous unsent suffix; the caller owns any trailing skip.
    pub fn filter(&self, bytes: &[u8]) -> FilteredOutput {
        self.partition(bytes, false)
    }

    /// True if every line of `bytes` is shaped like a `tmux -CC` control
    /// stream (`%` messages, plus response bodies inside `%begin`..`%end`/
    /// `%error` blocks). A leading partial line is skipped only when the
    /// stream is already mid-line inside a control line or response block.
    /// Plain text or blank lines outside a response block mean a stale latch
    /// over ordinary shell output, so lines must stay in byte order.
    fn tmux_cc_lines_are_control(&self, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return false;
        }
        let mut state = *self;
        let mut start = 0;
        if state.midline {
            if !state.control {
                return false;
            }
            let valid_midline = state.block
                || state.token().starts_with(b"%")
                || (!state.token_done
                    && !state.token().is_empty()
                    && TMUX_DCS.strip_prefix(state.token()).is_some_and(|rest| {
                        bytes
                            .strip_prefix(rest)
                            .is_some_and(|after| after.starts_with(b"%"))
                    }));
            if !valid_midline {
                return false;
            }
            let Some(nl) = memchr::memchr(b'\n', bytes) else {
                return false;
            };
            state.observe(&bytes[..=nl]);
            if !state.control {
                return false;
            }
            start = nl + 1;
        }
        while start < bytes.len() {
            let end =
                memchr::memchr(b'\n', &bytes[start..]).map_or(bytes.len(), |rel| start + rel + 1);
            let line = &bytes[start..end];
            if !state.block {
                let is_control_line = match line.strip_prefix(TMUX_DCS) {
                    Some(rest) => rest.starts_with(b"%"),
                    None if state.control => line.starts_with(b"%"),
                    None => arms_control_mode(line_first_token(line)),
                };
                if !is_control_line {
                    return false;
                }
            }
            state.observe(line);
            if !state.control {
                return false;
            }
            start = end;
        }
        true
    }

    /// Make command responses available before pane floods without losing bytes.
    pub fn promote_control(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        if !self.control
            && !bytes
                .split(|byte| *byte == b'\n')
                .any(|line| is_tmux_control_token(line_first_token(line)))
        {
            return None;
        }
        // EternalTerminal #930: a stale tmux -CC latch over plain output must
        // keep bytes in order instead of reordering blank or `%` lines ahead
        // of plain text.
        if !self.tmux_cc_lines_are_control(bytes) {
            return None;
        }
        // The incomplete suffix is an ordering barrier, including response
        // blocks whose lines are complete but whose %end has not arrived yet.
        let mut observed = *self;
        let mut offset = 0;
        let mut complete = 0;
        for line in bytes.split_inclusive(|byte| *byte == b'\n') {
            observed.observe(line);
            offset += line.len();
            if line.ends_with(b"\n") && !observed.block {
                complete = offset;
            }
        }
        let mut result = self.partition(&bytes[..complete], true);
        if result.kept.is_empty() || result.droppable.is_empty() {
            return None;
        }
        result.kept.extend(result.droppable);
        result.kept.extend_from_slice(&bytes[complete..]);
        Some(result.kept)
    }
    fn partition(&self, bytes: &[u8], retain_droppable: bool) -> FilteredOutput {
        let mut state = *self;
        let mut kept = Vec::new();
        let mut droppable = Vec::new();
        let mut skip_until_newline = false;
        // A control-mode line that was already partly sent must be finished,
        // including later non-`%` lines, or the client sees a fragment and
        // leaves tmux mode. Walk the backlog in a loop: the server decides
        // how many lines are buffered, so this must not recurse per line.
        let mut index = 0;
        if state.control
            && state.midline
            && !bytes.is_empty()
            && bytes[0] != b'%'
            && bytes[0] != b'\n'
        {
            while index < bytes.len() && bytes[index] != b'%' && bytes[index] != b'\n' {
                match bytes[index..].iter().position(|byte| *byte == b'\n') {
                    None => {
                        kept.extend_from_slice(&bytes[index..]);
                        state.observe(&bytes[index..]);
                        index = bytes.len();
                    }
                    Some(newline) => {
                        let end = index + newline + 1;
                        kept.extend_from_slice(&bytes[index..end]);
                        state.observe(&bytes[index..end]);
                        index = end;
                    }
                }
            }
        }
        for line in bytes[index..].split_inclusive(|byte| *byte == b'\n') {
            let token = line_first_token(line);
            let pane = matches!(token, b"%output" | b"%extended-output");
            let control_token =
                is_tmux_control_token(token) || (state.control && token.starts_with(b"%"));
            let dcs_terminator = state.control
                && !state.block
                && (token.starts_with(b"\x1b\\") || (state.escape && line.starts_with(b"\\")));
            let keep = state.block
                || (state.control && state.midline)
                || (control_token && !pane)
                || dcs_terminator
                || (state.control && token.is_empty());
            if keep {
                kept.extend_from_slice(line);
            } else {
                if retain_droppable {
                    droppable.extend_from_slice(line);
                }
                if pane && !line.ends_with(b"\n") {
                    skip_until_newline = true;
                }
            }
            state.observe(line);
        }
        FilteredOutput {
            dropped: bytes.len() - kept.len(),
            kept,
            skip_until_newline,
            droppable,
        }
    }
}

pub struct FilteredOutput {
    pub kept: Vec<u8>,
    pub dropped: usize,
    pub skip_until_newline: bool,
    droppable: Vec<u8>,
}
