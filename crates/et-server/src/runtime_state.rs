use std::collections::{HashMap, HashSet};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{JoinHandle, ThreadId};
use std::time::Instant;

use crate::registry::{RegistrationIdentity, Registry};
use crate::runtime_error::RuntimeError;
use crate::session_table::SessionTable;

pub(crate) struct RuntimeCore {
    pub(crate) registry: Registry,
    pub(crate) sessions: SessionTable,
    pub(crate) raw_sockets: Arc<RawSockets>,
    pub(crate) handlers: HandlerThreads,
    pub(crate) pre_auth_slots: Arc<PreAuthSlots>,
    pub(crate) shutdown: AtomicBool,
    pub(crate) forward_resolver: Arc<dyn et_net::forward::ForwardResolver>,
    /// Process start, for the post-restart `RETRY_LATER` grace window.
    pub(crate) started: Instant,
    pub(crate) disconnect_timeout_seconds: i32,
}

/// Queued or active handshakes. Further connections are closed on arrival
/// until a slot frees (upstream #890 / c0e36f2).
pub(crate) const MAX_PRE_AUTH_CONNECTIONS: usize = 64;

pub(crate) struct PreAuthSlots {
    active: AtomicUsize,
    limit: usize,
}

pub(crate) struct PreAuthGuard {
    slots: Arc<PreAuthSlots>,
}

impl PreAuthSlots {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            active: AtomicUsize::new(0),
            limit,
        }
    }

    pub(crate) fn try_acquire(self: Arc<Self>) -> Option<PreAuthGuard> {
        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < self.limit).then_some(active + 1)
            })
            .ok()?;
        Some(PreAuthGuard { slots: self })
    }
}

impl Drop for PreAuthGuard {
    fn drop(&mut self) {
        self.slots.active.fetch_sub(1, Ordering::Release);
    }
}

struct TrackedSocket {
    stream: TcpStream,
    registration: Option<RegistrationIdentity>,
    authenticated: bool,
    session_owner: bool,
}

pub(crate) struct RawSockets {
    next_id: AtomicU64,
    streams: Mutex<HashMap<u64, TrackedSocket>>,
}

pub(crate) struct RawSocketGuard {
    id: u64,
    sockets: Arc<RawSockets>,
}

impl RawSockets {
    pub(crate) fn new() -> Self {
        Self {
            next_id: AtomicU64::new(0),
            streams: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn track(
        self: &Arc<Self>,
        stream: &TcpStream,
    ) -> Result<RawSocketGuard, RuntimeError> {
        let clone = stream.try_clone().map_err(|source| RuntimeError::Io {
            operation: "clone accepted TCP stream",
            source,
        })?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut streams = self
            .streams
            .lock()
            .map_err(|_| RuntimeError::WorkerUnavailable)?;
        streams.insert(
            id,
            TrackedSocket {
                stream: clone,
                registration: None,
                authenticated: false,
                session_owner: false,
            },
        );
        Ok(RawSocketGuard {
            id,
            sockets: self.clone(),
        })
    }

    pub(crate) fn shutdown_all(&self) -> Result<(), RuntimeError> {
        let streams = self
            .streams
            .lock()
            .map_err(|_| RuntimeError::WorkerUnavailable)?;
        for tracked in streams.values() {
            let _ = tracked.stream.shutdown(Shutdown::Both);
        }
        Ok(())
    }

    pub(crate) fn shutdown_inactive_registration(
        &self,
        identity: &RegistrationIdentity,
    ) -> Result<(), RuntimeError> {
        let streams = self
            .streams
            .lock()
            .map_err(|_| RuntimeError::WorkerUnavailable)?;
        for tracked in streams.values() {
            if !tracked.session_owner
                && tracked
                    .registration
                    .as_ref()
                    .is_some_and(|current| current.same_generation(identity))
            {
                let _ = tracked.stream.shutdown(Shutdown::Both);
            }
        }
        Ok(())
    }

    /// Call while holding the session-table lock during expiry. This check
    /// observes authentication under the raw-socket lock, before removing the
    /// session; an unproven challenge cannot extend the deadline. Authentication
    /// publishes here before attempting to claim the session table.
    pub(crate) fn has_authenticated_registration(
        &self,
        identity: &RegistrationIdentity,
    ) -> Result<bool, RuntimeError> {
        let streams = self
            .streams
            .lock()
            .map_err(|_| RuntimeError::WorkerUnavailable)?;
        Ok(streams.values().any(|tracked| {
            tracked.authenticated
                && tracked
                    .registration
                    .as_ref()
                    .is_some_and(|current| current.same_generation(identity))
        }))
    }
}

impl RawSocketGuard {
    pub(crate) fn assign(
        &mut self,
        registration: RegistrationIdentity,
    ) -> Result<(), RuntimeError> {
        let mut streams = self
            .sockets
            .streams
            .lock()
            .map_err(|_| RuntimeError::WorkerUnavailable)?;
        // A known-id peer must not allocate an unbounded set of stalled
        // authentication workers. Newest wins: close the previous raw socket
        // for this registration generation before assigning this one. A
        // legitimate client can therefore displace a passkey-less staller.
        for (id, tracked) in streams.iter() {
            if *id != self.id
                && !tracked.authenticated
                && tracked
                    .registration
                    .as_ref()
                    .is_some_and(|current| current.same_generation(&registration))
            {
                let _ = tracked.stream.shutdown(Shutdown::Both);
            }
        }
        let tracked = streams
            .get_mut(&self.id)
            .ok_or(RuntimeError::WorkerUnavailable)?;
        tracked.registration = Some(registration);
        Ok(())
    }

    pub(crate) fn authenticate(&mut self) -> Result<(), RuntimeError> {
        let mut streams = self
            .sockets
            .streams
            .lock()
            .map_err(|_| RuntimeError::WorkerUnavailable)?;
        let tracked = streams
            .get_mut(&self.id)
            .ok_or(RuntimeError::WorkerUnavailable)?;
        tracked.authenticated = true;
        Ok(())
    }

    pub(crate) fn own_session(&mut self) -> Result<(), RuntimeError> {
        let mut streams = self
            .sockets
            .streams
            .lock()
            .map_err(|_| RuntimeError::WorkerUnavailable)?;
        let tracked = streams
            .get_mut(&self.id)
            .ok_or(RuntimeError::WorkerUnavailable)?;
        tracked.session_owner = true;
        Ok(())
    }
}

impl Drop for RawSocketGuard {
    fn drop(&mut self) {
        if let Ok(mut streams) = self.sockets.streams.lock() {
            streams.remove(&self.id);
        }
    }
}

struct HandlerThreadState {
    handles: Vec<JoinHandle<()>>,
    finished: HashSet<ThreadId>,
}

pub(crate) struct HandlerThreads {
    state: Mutex<HandlerThreadState>,
}

impl HandlerThreads {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(HandlerThreadState {
                handles: Vec::new(),
                finished: HashSet::new(),
            }),
        }
    }

    /// Record a handler thread that is in its final exit guard so the control
    /// loop can join it immediately without waiting for another connection
    /// (EternalTerminal #946).
    pub(crate) fn mark_finished(&self, id: ThreadId) {
        if let Ok(mut state) = self.state.lock() {
            state.finished.insert(id);
        }
    }

    pub(crate) fn push(&self, handle: JoinHandle<()>) -> Result<(), RuntimeError> {
        let completed = match self.state.lock() {
            Ok(mut state) => {
                let mut completed = Self::drain_finished(&mut state);
                if state.finished.remove(&handle.thread().id()) {
                    completed.push(handle);
                } else {
                    state.handles.push(handle);
                }
                completed
            }
            Err(_) => {
                let _ = handle.join();
                return Err(RuntimeError::WorkerUnavailable);
            }
        };
        Self::join_completed(completed)
    }

    /// Reap finished handler threads without waiting for another connection
    /// to arrive (EternalTerminal #946).
    pub(crate) fn reap(&self) -> Result<(), RuntimeError> {
        let completed = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| RuntimeError::WorkerUnavailable)?;
            Self::drain_finished(&mut state)
        };
        Self::join_completed(completed)
    }

    fn drain_finished(state: &mut HandlerThreadState) -> Vec<JoinHandle<()>> {
        let mut completed = Vec::new();
        let mut pending = Vec::with_capacity(state.handles.len());
        for existing in state.handles.drain(..) {
            let id = existing.thread().id();
            let marked = state.finished.remove(&id);
            if marked || existing.is_finished() {
                completed.push(existing);
            } else {
                pending.push(existing);
            }
        }
        state.handles = pending;
        completed
    }

    fn join_completed(completed: Vec<JoinHandle<()>>) -> Result<(), RuntimeError> {
        let mut panicked = false;
        for existing in completed {
            if existing.join().is_err() {
                panicked = true;
            }
        }
        if panicked {
            Err(RuntimeError::WorkerPanicked("TCP session handler"))
        } else {
            Ok(())
        }
    }

    pub(crate) fn take(&self) -> Result<Vec<JoinHandle<()>>, RuntimeError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| RuntimeError::WorkerUnavailable)?;
        state.finished.clear();
        Ok(std::mem::take(&mut state.handles))
    }

    pub(crate) fn count(&self) -> Result<usize, RuntimeError> {
        let state = self
            .state
            .lock()
            .map_err(|_| RuntimeError::WorkerUnavailable)?;
        Ok(state.handles.len())
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.state.lock().unwrap().handles.len()
    }
}

#[cfg(test)]
mod handler_tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn unfinished_handlers_remain_owned_until_shutdown() {
        let workers = HandlerThreads::new();
        let (stop_tx, stop_rx) = mpsc::channel();
        workers
            .push(thread::spawn(move || stop_rx.recv().unwrap()))
            .unwrap();
        let mut pending = workers.take().unwrap();
        assert_eq!(pending.len(), 1);
        stop_tx.send(()).unwrap();
        pending.pop().unwrap().join().unwrap();
    }

    #[test]
    fn completed_handlers_are_reaped_before_shutdown() {
        let workers = HandlerThreads::new();
        for _ in 0..128 {
            workers.push(completed_handle()).unwrap();
        }
        let (stop_tx, stop_rx) = mpsc::channel();
        workers
            .push(thread::spawn(move || stop_rx.recv().unwrap()))
            .unwrap();
        let observed = workers.len();
        let mut pending = workers.take().unwrap();
        stop_tx.send(()).unwrap();
        pending.pop().unwrap().join().unwrap();
        assert_eq!(observed, 1);
    }

    #[test]
    fn reaped_panicking_handlers_are_reported_as_worker_panics() {
        let workers = HandlerThreads::new();
        workers.push(completed_panicking_handle()).unwrap();
        let result = workers.push(completed_handle());
        assert!(matches!(
            result,
            Err(RuntimeError::WorkerPanicked("TCP session handler"))
        ));
    }

    #[test]
    fn finished_handlers_are_reaped_without_new_connections() {
        let workers = HandlerThreads::new();
        for _ in 0..8 {
            workers.push(completed_handle()).unwrap();
        }
        let (stop_tx, stop_rx) = mpsc::channel();
        workers
            .push(thread::spawn(move || stop_rx.recv().unwrap()))
            .unwrap();
        workers.reap().unwrap();
        assert_eq!(workers.len(), 1);
        stop_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !workers.state.lock().unwrap().handles[0].is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        workers.reap().unwrap();
        assert_eq!(workers.len(), 0);
    }

    #[test]
    fn handler_marked_finished_before_push_is_reaped_immediately() {
        let workers = Arc::new(HandlerThreads::new());
        let workers_clone = Arc::clone(&workers);
        let (done_tx, done_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            workers_clone.mark_finished(thread::current().id());
            let _ = done_tx.send(());
        });
        done_rx.recv().unwrap();
        workers.push(handle).unwrap();
        assert_eq!(workers.len(), 0);
        assert!(workers.state.lock().unwrap().finished.is_empty());
    }

    fn completed_handle() -> JoinHandle<()> {
        wait_until_finished(thread::spawn(|| ()))
    }

    fn completed_panicking_handle() -> JoinHandle<()> {
        wait_until_finished(thread::spawn(|| {
            panic!("intentional regression-test panic")
        }))
    }

    fn wait_until_finished(handle: JoinHandle<()>) -> JoinHandle<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !handle.is_finished() {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        handle
    }
}

#[cfg(test)]
mod pre_auth_tests {
    use super::*;

    #[test]
    fn pre_auth_slots_reject_excess_and_release_on_drop() {
        let slots = Arc::new(PreAuthSlots::new(1));
        let first = slots.clone().try_acquire().unwrap();
        assert!(slots.clone().try_acquire().is_none());
        drop(first);
        assert!(slots.try_acquire().is_some());
    }
}
