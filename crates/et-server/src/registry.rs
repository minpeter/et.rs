//! Synchronized terminal registration state.

use et_net::local::LocalStream;
use et_net::local_packet::RouterFraming;
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use et_core::crypto::{constant_time_eq, KEY_LEN};
use et_core::proto::TerminalUserInfo;

use crate::registry_validation::{validate, PeerIdentity};

#[derive(Clone, Debug)]
pub struct Registration {
    pub id: String,
    pub key: [u8; KEY_LEN],
    pub uid: u32,
    pub gid: u32,
    pub(crate) startup_ack: bool,
    /// How the router writes to this terminal once its session runs.
    pub(crate) router_framing: RouterFraming,
    /// The terminal re-registered with a live pty after its router socket died.
    pub(crate) pty_active: bool,
    pub(crate) had_reverse_tunnels: bool,
    pub(crate) disconnect_timeout_seconds: Option<i32>,
    /// A Linux terminal on the upstream stream that opens forwarded Unix
    /// destinations from its login session (EternalTerminal #934).
    pub(crate) socket_connect: bool,
    pub(crate) identity: Arc<()>,
}

impl PartialEq for Registration {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.key == other.key
            && self.uid == other.uid
            && self.gid == other.gid
            && self.startup_ack == other.startup_ack
            && self.router_framing == other.router_framing
            && self.pty_active == other.pty_active
            && self.had_reverse_tunnels == other.had_reverse_tunnels
            && self.disconnect_timeout_seconds == other.disconnect_timeout_seconds
            && self.socket_connect == other.socket_connect
    }
}

impl Eq for Registration {}

#[derive(Clone, Debug)]
pub(crate) struct RegistrationIdentity {
    id: String,
    identity: Arc<()>,
}

pub(crate) struct RegisteredTerminal {
    pub(crate) identity: RegistrationIdentity,
    pub(crate) watcher: LocalStream,
    pub(crate) startup_ack: bool,
    pub(crate) router_framing: RouterFraming,
    /// The terminal re-registered a live PTY after its router socket died,
    /// so its recovery grace must be swept.
    pub(crate) resumed: bool,
    /// Previous registration generation replaced when a dead-peer duplicate
    /// re-registered with matching credentials (EternalTerminal #942).
    pub(crate) superseded: Option<RegistrationIdentity>,
}

struct StoredRegistration {
    info: Registration,
    stream: LocalStream,
    startup: StartupState,
    registered_at: Instant,
}

#[derive(Clone)]
enum StartupState {
    Legacy,
    Pending,
    Complete(Result<(), String>),
}

struct CompletedStartup {
    identity: Arc<()>,
    result: Result<(), String>,
    completed_at: Instant,
}

#[derive(Default)]
struct RegistryState {
    registrations: HashMap<String, StoredRegistration>,
    /// Ids removed in this process. A challenge client that returns during
    /// the post-start grace window must not be told to retry a session that
    /// already ended.
    removed: HashMap<String, Instant>,
    /// Startup acknowledgements retained briefly by registration identity so a
    /// fast-exiting terminal (sending `STARTUP_STATUS` + output + HUP in the
    /// same wakeup) still lets `wait_for_startup` observe the real outcome and
    /// lets lifecycle defer teardown until the bridge drains buffered bytes.
    completed_startups: HashMap<usize, CompletedStartup>,
}

#[derive(Default)]
struct RegistryInner {
    state: Mutex<RegistryState>,
    changed: Condvar,
}

#[derive(Clone, Default)]
pub struct Registry {
    inner: Arc<RegistryInner>,
}

#[derive(Debug)]
pub enum RegistrationError {
    Invalid,
    Duplicate,
    Unavailable,
    Timeout,
    Io(io::Error),
}

impl std::fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => write!(f, "terminal registration is invalid"),
            Self::Duplicate => write!(f, "terminal id is already registered"),
            Self::Unavailable => write!(f, "terminal registry is unavailable"),
            Self::Timeout => write!(f, "timed out waiting for terminal registration"),
            Self::Io(error) => write!(f, "terminal registration stream: {error}"),
        }
    }
}

impl std::error::Error for RegistrationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn register(
        &self,
        user_info: TerminalUserInfo,
        stream: LocalStream,
        peer: PeerIdentity,
    ) -> Result<RegisteredTerminal, RegistrationError> {
        let registration = validate(user_info, peer)?;
        let watcher = stream.try_clone().map_err(RegistrationError::Io)?;
        // The Windows router peeks this handle for EOF, which requires
        // non-blocking mode so a live session never stalls the loop.
        #[cfg(windows)]
        watcher
            .set_nonblocking(true)
            .map_err(RegistrationError::Io)?;
        let identity = registration.identity();
        let resumed = registration.pty_active;
        let mut state = self.lock()?;
        match state.registrations.entry(registration.id.clone()) {
            Entry::Vacant(entry) => {
                let startup_ack = registration.startup_ack;
                let router_framing = registration.router_framing;
                let startup = if startup_ack {
                    StartupState::Pending
                } else {
                    StartupState::Legacy
                };
                entry.insert(StoredRegistration {
                    info: registration,
                    stream,
                    startup,
                    registered_at: Instant::now(),
                });
                self.inner.changed.notify_all();
                Ok(RegisteredTerminal {
                    identity,
                    watcher,
                    startup_ack,
                    router_framing,
                    resumed,
                    superseded: None,
                })
            }
            Entry::Occupied(mut entry) => {
                // A terminal that lost its router socket re-registers the same
                // id. Replace only a dead peer with matching uid and passkey
                // (upstream UserTerminalRouter + EternalTerminal #942); a live
                // duplicate or credential mismatch stays rejected without
                // clobbering the existing slot.
                let existing = entry.get();
                let same_credentials = constant_time_eq(&existing.info.key, &registration.key)
                    && existing.info.uid == registration.uid;
                if !same_credentials || !peer_closed(&existing.stream) {
                    return Err(RegistrationError::Duplicate);
                }
                let superseded = Some(existing.info.identity());
                let startup_ack = registration.startup_ack;
                let router_framing = registration.router_framing;
                let startup = if startup_ack {
                    StartupState::Pending
                } else {
                    StartupState::Legacy
                };
                entry.insert(StoredRegistration {
                    info: registration,
                    stream,
                    startup,
                    registered_at: Instant::now(),
                });
                self.inner.changed.notify_all();
                Ok(RegisteredTerminal {
                    identity,
                    watcher,
                    startup_ack,
                    router_framing,
                    resumed,
                    superseded,
                })
            }
        }
    }

    pub(crate) fn report_startup(
        &self,
        identity: &RegistrationIdentity,
        result: Result<(), String>,
    ) -> Result<(), RegistrationError> {
        let mut state = self.lock()?;
        let stored = state
            .registrations
            .get_mut(identity.id())
            .filter(|stored| identity.matches(&stored.info))
            .ok_or(RegistrationError::Unavailable)?;
        if !matches!(stored.startup, StartupState::Pending) {
            return Err(RegistrationError::Invalid);
        }
        stored.startup = StartupState::Complete(result.clone());
        let now = Instant::now();
        prune_completed_startups(&mut state.completed_startups, now);
        state.completed_startups.insert(
            Arc::as_ptr(&identity.identity) as usize,
            CompletedStartup {
                identity: identity.identity.clone(),
                result,
                completed_at: now,
            },
        );
        self.inner.changed.notify_all();
        Ok(())
    }

    pub(crate) fn startup_completed(&self, identity: &RegistrationIdentity) -> bool {
        let Ok(state) = self.lock() else {
            return false;
        };
        if let Some(stored) = state
            .registrations
            .get(identity.id())
            .filter(|stored| identity.matches(&stored.info))
        {
            if matches!(stored.startup, StartupState::Complete(_)) {
                return true;
            }
        }
        let key = Arc::as_ptr(&identity.identity) as usize;
        state
            .completed_startups
            .get(&key)
            .is_some_and(|completed| Arc::ptr_eq(&completed.identity, &identity.identity))
    }

    pub(crate) fn wait_for_startup(
        &self,
        registration: &Registration,
        deadline: Instant,
    ) -> Result<(), RegistrationError> {
        let mut state = self.lock()?;
        loop {
            if let Some(stored) = state
                .registrations
                .get(&registration.id)
                .filter(|stored| stored.info.same_generation(registration))
            {
                match &stored.startup {
                    StartupState::Legacy | StartupState::Complete(Ok(())) => return Ok(()),
                    StartupState::Complete(Err(message)) => {
                        return Err(RegistrationError::Io(io::Error::other(message.clone())))
                    }
                    StartupState::Pending => {}
                }
            } else {
                let key = Arc::as_ptr(&registration.identity) as usize;
                if let Some(completed) = state.completed_startups.get(&key) {
                    if Arc::ptr_eq(&completed.identity, &registration.identity) {
                        return match &completed.result {
                            Ok(()) => Ok(()),
                            Err(message) => {
                                Err(RegistrationError::Io(io::Error::other(message.clone())))
                            }
                        };
                    }
                }
                return Err(RegistrationError::Unavailable);
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(RegistrationError::Timeout)?;
            let (next, wait) = self
                .inner
                .changed
                .wait_timeout(state, remaining)
                .map_err(|_| RegistrationError::Unavailable)?;
            state = next;
            if wait.timed_out() {
                return Err(RegistrationError::Timeout);
            }
        }
    }

    pub(crate) fn remove_if_current(
        &self,
        identity: &RegistrationIdentity,
    ) -> Result<bool, RegistrationError> {
        let mut state = self.lock()?;
        let matches = state
            .registrations
            .get(identity.id())
            .is_some_and(|stored| identity.matches(&stored.info));
        if matches {
            let id = identity.id().to_owned();
            state.registrations.remove(&id);
            let now = Instant::now();
            prune_removed(&mut state.removed, now);
            state.removed.insert(id, now);
            self.inner.changed.notify_all();
        }
        Ok(matches)
    }

    /// True when this process removed `id` inside the recovery grace window.
    pub(crate) fn was_removed(&self, id: &str) -> Result<bool, RegistrationError> {
        let mut state = self.lock()?;
        let now = Instant::now();
        prune_removed(&mut state.removed, now);
        Ok(state.removed.contains_key(id))
    }

    pub(crate) fn contains(
        &self,
        identity: &RegistrationIdentity,
    ) -> Result<bool, RegistrationError> {
        let state = self.lock()?;
        Ok(state
            .registrations
            .get(identity.id())
            .is_some_and(|stored| identity.matches(&stored.info)))
    }

    pub(crate) fn clear(&self) -> Result<(), RegistrationError> {
        let mut state = self.lock()?;
        state.registrations.clear();
        self.inner.changed.notify_all();
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Option<Registration>, RegistrationError> {
        let state = self.lock()?;
        Ok(state
            .registrations
            .get(id)
            .map(|stored| stored.info.clone()))
    }

    pub(crate) fn resumed(&self) -> Result<Vec<(Registration, Instant)>, RegistrationError> {
        Ok(self
            .lock()?
            .registrations
            .values()
            .filter(|stored| stored.info.pty_active)
            .map(|stored| (stored.info.clone(), stored.registered_at))
            .collect())
    }

    /// Whether any registered terminal resumed a live PTY.
    pub(crate) fn has_resumed(&self) -> Result<bool, RegistrationError> {
        Ok(self
            .lock()?
            .registrations
            .values()
            .any(|stored| stored.info.pty_active))
    }

    pub(crate) fn clone_stream(
        &self,
        registration: &Registration,
    ) -> Result<LocalStream, RegistrationError> {
        let registrations = self
            .inner
            .state
            .lock()
            .map_err(|_| RegistrationError::Unavailable)?;
        let stored = registrations
            .registrations
            .get(&registration.id)
            .filter(|stored| stored.info.same_generation(registration))
            .ok_or(RegistrationError::Unavailable)?;
        stored.stream.try_clone().map_err(RegistrationError::Io)
    }

    pub fn wait_for(&self, id: &str, timeout: Duration) -> Result<Registration, RegistrationError> {
        self.wait_for_condition(id, timeout, true)?
            .ok_or(RegistrationError::Timeout)
    }

    pub fn wait_until_absent(&self, id: &str, timeout: Duration) -> Result<(), RegistrationError> {
        self.wait_for_condition(id, timeout, false).map(|_| ())
    }

    pub fn len(&self) -> Result<usize, RegistrationError> {
        Ok(self.lock()?.registrations.len())
    }

    pub fn is_empty(&self) -> Result<bool, RegistrationError> {
        self.len().map(|length| length == 0)
    }

    fn wait_for_condition(
        &self,
        id: &str,
        timeout: Duration,
        present: bool,
    ) -> Result<Option<Registration>, RegistrationError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(RegistrationError::Timeout)?;
        let mut state = self.lock()?;
        loop {
            let registration = state
                .registrations
                .get(id)
                .map(|stored| stored.info.clone());
            if registration.is_some() == present {
                return Ok(registration);
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(RegistrationError::Timeout)?;
            let (next, wait) = self
                .inner
                .changed
                .wait_timeout(state, remaining)
                .map_err(|_| RegistrationError::Unavailable)?;
            state = next;
            if wait.timed_out() {
                let exists = state.registrations.contains_key(id);
                if exists != present {
                    return Err(RegistrationError::Timeout);
                }
            }
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, RegistryState>, RegistrationError> {
        self.inner
            .state
            .lock()
            .map_err(|_| RegistrationError::Unavailable)
    }
}

fn prune_removed(removed: &mut HashMap<String, Instant>, now: Instant) {
    removed.retain(|_, removed_at| {
        now.saturating_duration_since(*removed_at) <= et_core::RECOVERY_GRACE
    });
}

fn prune_completed_startups(completed: &mut HashMap<usize, CompletedStartup>, now: Instant) {
    completed.retain(|_, entry| {
        now.saturating_duration_since(entry.completed_at) <= et_core::RECOVERY_GRACE
    });
}

/// True when the registered terminal socket is already closed.
///
/// Treats `POLLHUP`/`POLLERR` as closed even when unread output remains
/// buffered in the socket (e.g., under bridge backpressure), and peeks
/// non-blockingly on plain `POLLIN` so a live idle or concurrently-read
/// session is never stalled.
#[cfg(unix)]
fn peer_closed(stream: &LocalStream) -> bool {
    use rustix::event::{poll, PollFd, PollFlags};
    use rustix::net::{recv, RecvFlags};

    let mut descriptors = [PollFd::new(
        stream,
        PollFlags::IN | PollFlags::HUP | PollFlags::ERR,
    )];
    let Ok(timeout) = rustix::time::Timespec::try_from(Duration::ZERO) else {
        return false;
    };
    if poll(&mut descriptors, Some(&timeout)).is_err() {
        return false;
    }
    let events = descriptors[0].revents();
    if events.intersects(PollFlags::HUP | PollFlags::ERR) {
        return true;
    }
    if !events.intersects(PollFlags::IN) {
        return false;
    }
    let mut byte = [0u8; 1];
    match recv(stream, &mut byte, RecvFlags::PEEK | RecvFlags::DONTWAIT) {
        Ok((_, 0)) => true,
        Ok(_) => false,
        Err(error) if error == rustix::io::Errno::AGAIN || error == rustix::io::Errno::INTR => {
            false
        }
        Err(_) => true,
    }
}

#[cfg(windows)]
fn peer_closed(stream: &LocalStream) -> bool {
    let previous = stream.set_nonblocking(true);
    if previous.is_err() {
        return false;
    }
    let mut byte = [0u8; 1];
    let closed = match stream.peek(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(error)
            if error.kind() == io::ErrorKind::WouldBlock
                || error.kind() == io::ErrorKind::Interrupted =>
        {
            false
        }
        Err(_) => true,
    };
    let _ = stream.set_nonblocking(false);
    closed
}

impl Registration {
    pub(crate) fn same_generation(&self, other: &Self) -> bool {
        self.id == other.id && Arc::ptr_eq(&self.identity, &other.identity)
    }

    pub(crate) fn identity(&self) -> RegistrationIdentity {
        RegistrationIdentity {
            id: self.id.clone(),
            identity: self.identity.clone(),
        }
    }
}

impl RegistrationIdentity {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn matches(&self, registration: &Registration) -> bool {
        self.id == registration.id && Arc::ptr_eq(&self.identity, &registration.identity)
    }

    pub(crate) fn same_generation(&self, other: &Self) -> bool {
        self.id == other.id && Arc::ptr_eq(&self.identity, &other.identity)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    const ID: &str = "supersededid0001";
    const KEY_A: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
    const KEY_B: &str = "0123456789abcdefghijklmnopqrstuv";

    fn user_info(id: &str, key: &str, uid: u32, gid: u32) -> TerminalUserInfo {
        TerminalUserInfo {
            id: Some(id.to_owned()),
            passkey: Some(key.to_owned()),
            uid: Some(i64::from(uid)),
            gid: Some(i64::from(gid)),
            fd: None,
            ptyactive: None,
            hadreversetunnels: None,
            disconnect_timeout_seconds: None,
            upstream_router_stream: None,
            supports_socket_connect: None,
        }
    }

    #[test]
    fn dead_peer_replacement_requires_matching_uid_and_key() {
        let registry = Registry::new();
        let (server1, peer1) = UnixStream::pair().unwrap();
        let first = registry
            .register(
                user_info(ID, KEY_A, 1000, 1000),
                server1,
                PeerIdentity::Unix {
                    uid: 1000,
                    gid: 1000,
                },
            )
            .unwrap();
        assert!(first.superseded.is_none());

        // Close the first peer so the existing slot is dead.
        drop(peer1);

        // Wrong passkey must be rejected without clobbering the dead slot.
        let (server_wrong_key, _peer_wrong_key) = UnixStream::pair().unwrap();
        let err = registry
            .register(
                user_info(ID, KEY_B, 1000, 1000),
                server_wrong_key,
                PeerIdentity::Unix {
                    uid: 1000,
                    gid: 1000,
                },
            )
            .err()
            .expect("wrong passkey must not replace dead peer");
        assert!(matches!(err, RegistrationError::Duplicate));
        assert!(registry.contains(&first.identity).unwrap());
        assert_eq!(registry.get(ID).unwrap().unwrap().key, *KEY_A.as_bytes());

        // Wrong uid must be rejected without clobbering the dead slot.
        let (server_wrong_uid, _peer_wrong_uid) = UnixStream::pair().unwrap();
        let err = registry
            .register(
                user_info(ID, KEY_A, 1001, 1001),
                server_wrong_uid,
                PeerIdentity::Unix {
                    uid: 1001,
                    gid: 1001,
                },
            )
            .err()
            .expect("wrong uid must not replace dead peer");
        assert!(matches!(err, RegistrationError::Duplicate));
        assert!(registry.contains(&first.identity).unwrap());

        // Matching uid + passkey supersedes the dead peer and returns its identity.
        let (server2, _peer2) = UnixStream::pair().unwrap();
        let second = registry
            .register(
                user_info(ID, KEY_A, 1000, 1000),
                server2,
                PeerIdentity::Unix {
                    uid: 1000,
                    gid: 1000,
                },
            )
            .unwrap();
        let superseded = second
            .superseded
            .expect("superseding a dead peer must return the old identity");
        assert!(superseded.same_generation(&first.identity));
        assert!(!registry.contains(&first.identity).unwrap());
        assert!(registry.contains(&second.identity).unwrap());
    }

    #[test]
    fn dead_peer_replacement_succeeds_with_unread_bytes_and_live_peer_is_protected() {
        let registry = Registry::new();
        let (server1, mut peer1) = UnixStream::pair().unwrap();
        let first = registry
            .register(
                user_info(ID, KEY_A, 1000, 1000),
                server1,
                PeerIdentity::Unix {
                    uid: 1000,
                    gid: 1000,
                },
            )
            .unwrap();

        // Live idle peer cannot be replaced even with matching credentials.
        let (server_idle_dup, _peer_idle_dup) = UnixStream::pair().unwrap();
        assert!(matches!(
            registry.register(
                user_info(ID, KEY_A, 1000, 1000),
                server_idle_dup,
                PeerIdentity::Unix {
                    uid: 1000,
                    gid: 1000,
                },
            ),
            Err(RegistrationError::Duplicate)
        ));

        // Live peer with unread buffered output still cannot be replaced.
        peer1.write_all(b"buffered-output").unwrap();
        let (server_live_dup, _peer_live_dup) = UnixStream::pair().unwrap();
        assert!(matches!(
            registry.register(
                user_info(ID, KEY_A, 1000, 1000),
                server_live_dup,
                PeerIdentity::Unix {
                    uid: 1000,
                    gid: 1000,
                },
            ),
            Err(RegistrationError::Duplicate)
        ));
        assert!(registry.contains(&first.identity).unwrap());

        // Once the peer closes, unread buffered bytes must not hide HUP.
        drop(peer1);
        let (server2, _peer2) = UnixStream::pair().unwrap();
        let second = registry
            .register(
                user_info(ID, KEY_A, 1000, 1000),
                server2,
                PeerIdentity::Unix {
                    uid: 1000,
                    gid: 1000,
                },
            )
            .unwrap();
        assert!(second
            .superseded
            .as_ref()
            .is_some_and(|old| old.same_generation(&first.identity)));
        assert!(registry.contains(&second.identity).unwrap());
    }
}
