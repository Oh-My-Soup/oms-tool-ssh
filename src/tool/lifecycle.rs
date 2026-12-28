//! Session registry state, monotonic session instance IDs, and per-host async transport locking.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
};

use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use super::{HostKeyPolicy, SshTool};
use crate::{
    auth::AuthMethod, endpoint::SshEndpoint, error::SshError, host_info::SshHostInfo,
    security::SshPortForward, session_info::SshSessionInfo,
};

pub(super) type HostKey = (String, u16);

pub(super) fn host_key(endpoint: &SshEndpoint) -> HostKey {
    (endpoint.host.to_ascii_lowercase(), endpoint.port)
}

/// Monotonic per-tool identifier for a live session instance, preventing ABA mismatches when a
/// session name is disconnected and reconnected to the same endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct SessionInstanceId(u64);

#[derive(Clone)]
pub(super) struct ActiveSessionRecord {
    pub(super) instance_id: SessionInstanceId,
    pub(super) name: String,
    pub(super) endpoint: SshEndpoint,
    pub(super) auth: AuthMethod,
    pub(super) proxy_jump: Vec<SshEndpoint>,
    pub(super) host_info: Option<SshHostInfo>,
    pub(super) forwards: Vec<SshPortForward>,
    /// `None` if only the transport itself saw the key.
    pub(super) verified_fingerprint: Option<String>,
    /// Optional per-host verification policy from `ssh.json`, re-enforced on `exec` and `forward`.
    pub(super) host_key_policy: Option<HostKeyPolicy>,
}

impl fmt::Debug for ActiveSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveSessionRecord")
            .field("instance_id", &self.instance_id)
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .field("auth", &self.auth) // AuthMethod::Debug already redacts handles!
            .field("proxy_jump", &self.proxy_jump)
            .field("host_info", &self.host_info)
            .field("forwards", &self.forwards)
            .field("verified_fingerprint", &self.verified_fingerprint)
            .field("host_key_policy", &self.host_key_policy)
            .finish()
    }
}

/// Borrowed transport identity `(endpoint, auth, proxy_jump)` identifying a unique OpenSSH
/// tunnel / `ControlMaster` route so sibling credentials or jump routes never collide.
#[derive(Clone, Copy)]
pub(super) struct TransportRoute<'scope> {
    pub(super) endpoint: &'scope SshEndpoint,
    pub(super) auth: &'scope AuthMethod,
    pub(super) proxy_jump: &'scope [SshEndpoint],
}

impl ActiveSessionRecord {
    pub(super) fn matches_transport_route(&self, route: TransportRoute<'_>) -> bool {
        self.endpoint.is_same_host(route.endpoint)
            && self.endpoint.username == route.endpoint.username
            && self.auth == *route.auth
            && self.proxy_jump == route.proxy_jump
    }

    pub(super) fn add_forwards(&mut self, started: &[SshPortForward]) {
        for forward in started {
            if !self.forwards.contains(forward) {
                self.forwards.push(forward.clone());
            }
        }
    }

    pub(super) fn to_public_info(&self) -> SshSessionInfo {
        SshSessionInfo {
            name: self.name.clone(),
            address: self.endpoint.format_address(),
            auth: self.auth.public_kind().to_owned(),
            host_info: self.host_info.clone(),
            ad_hoc: true,
            forwards: self.forwards.clone(),
            host_key_fingerprint: self.verified_fingerprint.clone(),
        }
    }
}

type QueuedForward = (SshEndpoint, AuthMethod, Vec<SshEndpoint>, SshPortForward);
type QueuedAuthRoute = (SshEndpoint, AuthMethod, Vec<SshEndpoint>);

pub(super) struct PendingHostCleanup {
    endpoint: SshEndpoint,
    forwards: Vec<QueuedForward>,
    closed_auths: Vec<QueuedAuthRoute>,
    close_if_unused: bool,
}

impl PendingHostCleanup {
    fn new(endpoint: SshEndpoint) -> Self {
        Self {
            endpoint,
            forwards: Vec::new(),
            closed_auths: Vec::new(),
            close_if_unused: false,
        }
    }

    fn merge(
        &mut self,
        route: TransportRoute<'_>,
        forwards: &[SshPortForward],
        close_if_unused: bool,
    ) {
        for forward in forwards {
            let entry = (
                route.endpoint.clone(),
                route.auth.clone(),
                route.proxy_jump.to_vec(),
                forward.clone(),
            );
            if !self.forwards.contains(&entry) {
                self.forwards.push(entry);
            }
        }
        if close_if_unused {
            let auth_entry = (
                route.endpoint.clone(),
                route.auth.clone(),
                route.proxy_jump.to_vec(),
            );
            if !self.closed_auths.contains(&auth_entry) {
                self.closed_auths.push(auth_entry);
            }
        }
        self.close_if_unused |= close_if_unused;
    }

    fn merge_raw(
        &mut self,
        forwards: &[QueuedForward],
        closed_auths: &[QueuedAuthRoute],
        close_if_unused: bool,
    ) {
        for entry in forwards {
            if !self.forwards.contains(entry) {
                self.forwards.push(entry.clone());
            }
        }
        for auth_entry in closed_auths {
            if !self.closed_auths.contains(auth_entry) {
                self.closed_auths.push(auth_entry.clone());
            }
        }
        self.close_if_unused |= close_if_unused;
    }
}

#[derive(Default)]
pub(super) struct SessionState {
    last_instance_id: u64,
    pub(super) sessions: BTreeMap<String, ActiveSessionRecord>,
    /// Weak references to active per-host async locks so idle entries are pruned automatically.
    host_locks: BTreeMap<HostKey, Weak<AsyncMutex<()>>>,
    /// Hosts for which `open_connection` has been initiated and `close_connection` has not yet
    /// succeeded.
    pub(super) connected_hosts: BTreeSet<HostKey>,
    /// Deferred host teardown queued by a `disconnect` (or a cancelled `connect`/`forward`) so
    /// the current or next host-lock holder finishes cleanup even if the caller is dropped.
    pending_cleanup: BTreeMap<HostKey, PendingHostCleanup>,
}

impl SessionState {
    pub(super) fn next_instance_id(&mut self) -> Result<SessionInstanceId, SshError> {
        let next = self.last_instance_id.checked_add(1).ok_or_else(|| {
            SshError::Transport("SSH session instance ID space exhausted".to_owned())
        })?;
        self.last_instance_id = next;
        Ok(SessionInstanceId(next))
    }

    pub(super) fn queue_cleanup(
        &mut self,
        route: TransportRoute<'_>,
        forwards: &[SshPortForward],
        close_if_unused: bool,
    ) {
        if forwards.is_empty() && !close_if_unused {
            return;
        }
        let key = host_key(route.endpoint);
        let entry = self
            .pending_cleanup
            .entry(key)
            .or_insert_with(|| PendingHostCleanup::new(route.endpoint.clone()));
        entry.merge(route, forwards, close_if_unused);
    }

    fn queue_cleanup_raw(
        &mut self,
        endpoint: &SshEndpoint,
        forwards: &[QueuedForward],
        closed_auths: &[QueuedAuthRoute],
        close_if_unused: bool,
    ) {
        if forwards.is_empty() && closed_auths.is_empty() && !close_if_unused {
            return;
        }
        let key = host_key(endpoint);
        let entry = self
            .pending_cleanup
            .entry(key)
            .or_insert_with(|| PendingHostCleanup::new(endpoint.clone()));
        entry.merge_raw(forwards, closed_auths, close_if_unused);
    }
}

fn lock_session_state(state: &Mutex<SessionState>) -> MutexGuard<'_, SessionState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

struct HostLockCleanup {
    state: Arc<Mutex<SessionState>>,
    key: HostKey,
}

impl Drop for HostLockCleanup {
    fn drop(&mut self) {
        let mut state = lock_session_state(&self.state);
        if state
            .host_locks
            .get(&self.key)
            .is_some_and(|weak| weak.strong_count() == 0)
        {
            state.host_locks.remove(&self.key);
        }
    }
}

/// Serializes transport lifecycle transitions (`open_connection`, `start_forward`, `stop_forward`,
/// `close_connection`) for a single `(host, port)` and prunes the map entry once unused.
pub(super) struct HostLockGuard {
    // Field order matters: releasing `_mutex_guard` drops the `Arc` before `_cleanup` checks
    // `Weak::strong_count() == 0`.
    _mutex_guard: OwnedMutexGuard<()>,
    _cleanup: HostLockCleanup,
}

/// RAII guard that queues teardown into [`SessionState::pending_cleanup`] if an in-flight
/// `connect` or `forward` future is dropped or returns an error before committing.
pub(super) struct PendingCleanupGuard {
    state: Arc<Mutex<SessionState>>,
    endpoint: SshEndpoint,
    auth: AuthMethod,
    proxy_jump: Vec<SshEndpoint>,
    started_forwards: Vec<SshPortForward>,
    in_flight_forward: Option<SshPortForward>,
    close_if_unused: bool,
    active: bool,
}

impl PendingCleanupGuard {
    pub(super) fn new(
        state: &Arc<Mutex<SessionState>>,
        route: TransportRoute<'_>,
        close_if_unused: bool,
    ) -> Self {
        Self {
            state: Arc::clone(state),
            endpoint: route.endpoint.clone(),
            auth: route.auth.clone(),
            proxy_jump: route.proxy_jump.to_vec(),
            started_forwards: Vec::new(),
            in_flight_forward: None,
            close_if_unused,
            active: true,
        }
    }

    pub(super) fn started_forwards(&self) -> &[SshPortForward] {
        &self.started_forwards
    }

    pub(super) fn begin_forward(&mut self, forward: SshPortForward) {
        self.in_flight_forward = Some(forward);
    }

    pub(super) fn finish_forward(&mut self) {
        if let Some(forward) = self.in_flight_forward.take() {
            if !self.started_forwards.contains(&forward) {
                self.started_forwards.push(forward);
            }
        }
    }

    pub(super) fn clear_in_flight_forward(&mut self) {
        self.in_flight_forward = None;
    }

    pub(super) fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingCleanupGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if let Some(in_flight) = self.in_flight_forward.take() {
            if !self.started_forwards.contains(&in_flight) {
                self.started_forwards.push(in_flight);
            }
        }
        let mut state = lock_session_state(&self.state);
        let route = TransportRoute {
            endpoint: &self.endpoint,
            auth: &self.auth,
            proxy_jump: &self.proxy_jump,
        };
        state.queue_cleanup(route, &self.started_forwards, self.close_if_unused);
    }
}

/// RAII guard that re-queues any unfinished host cleanup work into
/// [`SessionState::pending_cleanup`] if [`SshTool::drain_pending_cleanup`] is cancelled or exits
/// early on a transport close error.
struct DrainCleanupGuard {
    state: Arc<Mutex<SessionState>>,
    endpoint: SshEndpoint,
    remaining_forwards: VecDeque<QueuedForward>,
    remaining_auths: VecDeque<QueuedAuthRoute>,
    close_if_unused: bool,
}

impl DrainCleanupGuard {
    fn new(state: &Arc<Mutex<SessionState>>, pending: PendingHostCleanup) -> Self {
        Self {
            state: Arc::clone(state),
            endpoint: pending.endpoint,
            remaining_forwards: VecDeque::from(pending.forwards),
            remaining_auths: VecDeque::from(pending.closed_auths),
            close_if_unused: pending.close_if_unused,
        }
    }
}

impl Drop for DrainCleanupGuard {
    fn drop(&mut self) {
        if self.remaining_forwards.is_empty()
            && self.remaining_auths.is_empty()
            && !self.close_if_unused
        {
            return;
        }
        let remaining_fwds = self.remaining_forwards.make_contiguous();
        let remaining_auths = self.remaining_auths.make_contiguous();
        let mut state = lock_session_state(&self.state);
        state.queue_cleanup_raw(
            &self.endpoint,
            remaining_fwds,
            remaining_auths,
            self.close_if_unused,
        );
    }
}

impl SshTool {
    pub(super) fn lock_state(&self) -> MutexGuard<'_, SessionState> {
        lock_session_state(&self.state)
    }

    pub(super) async fn lock_host(&self, endpoint: &SshEndpoint) -> HostLockGuard {
        let key = host_key(endpoint);
        // Declare `cleanup` before `mutex` so dropping a cancelled `lock_owned` future releases
        // the strong `Arc` before `cleanup` checks `Weak::strong_count() == 0`.
        let cleanup = HostLockCleanup {
            state: Arc::clone(&self.state),
            key: key.clone(),
        };
        let mutex = {
            let mut state = self.lock_state();
            if let Some(existing) = state.host_locks.get(&key).and_then(Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(AsyncMutex::new(()));
                state.host_locks.insert(key, Arc::downgrade(&fresh));
                fresh
            }
        };
        let mutex_guard = mutex.lock_owned().await;
        HostLockGuard {
            _mutex_guard: mutex_guard,
            _cleanup: cleanup,
        }
    }

    pub(super) fn open_session(&self, name: &str) -> Result<(SshEndpoint, AuthMethod), SshError> {
        self.open_session_with_proxy_jump(name)
            .map(|(endpoint, auth, _)| (endpoint, auth))
    }

    pub(super) fn open_session_with_proxy_jump(
        &self,
        name: &str,
    ) -> Result<(SshEndpoint, AuthMethod, Vec<SshEndpoint>), SshError> {
        self.open_session_instance_with_proxy_jump(name)
            .map(|(_, endpoint, auth, proxy_jump)| (endpoint, auth, proxy_jump))
    }

    #[cfg(test)]
    pub(super) fn open_session_instance(
        &self,
        name: &str,
    ) -> Result<(SessionInstanceId, SshEndpoint, AuthMethod), SshError> {
        self.open_session_instance_with_proxy_jump(name)
            .map(|(id, endpoint, auth, _)| (id, endpoint, auth))
    }

    pub(super) fn open_session_host_key_policy(
        &self,
        name: &str,
    ) -> Result<Option<HostKeyPolicy>, SshError> {
        self.lock_state()
            .sessions
            .get(name)
            .map(|record| record.host_key_policy.clone())
            .ok_or_else(|| {
                SshError::NotFound(format!(
                    "unknown SSH session `{name}`; open it with op=\"connect\" first"
                ))
            })
    }

    pub(super) fn open_session_instance_with_proxy_jump(
        &self,
        name: &str,
    ) -> Result<(SessionInstanceId, SshEndpoint, AuthMethod, Vec<SshEndpoint>), SshError> {
        self.lock_state()
            .sessions
            .get(name)
            .map(|record| {
                (
                    record.instance_id,
                    record.endpoint.clone(),
                    record.auth.clone(),
                    record.proxy_jump.clone(),
                )
            })
            .ok_or_else(|| {
                SshError::NotFound(format!(
                    "unknown SSH session `{name}`; open it with op=\"connect\" first"
                ))
            })
    }

    pub(super) fn session_shares_forward_route(
        &self,
        session: &ActiveSessionRecord,
        route: TransportRoute<'_>,
    ) -> bool {
        if self.config.transport.isolates_forwards_by_route() {
            session.matches_transport_route(route)
        } else {
            session.endpoint.is_same_host(route.endpoint)
        }
    }

    fn is_forward_in_use(&self, route: TransportRoute<'_>, forward: &SshPortForward) -> bool {
        self.lock_state().sessions.values().any(|session| {
            self.session_shares_forward_route(session, route) && session.forwards.contains(forward)
        })
    }

    fn is_session_auth_in_use(&self, route: TransportRoute<'_>) -> bool {
        self.lock_state()
            .sessions
            .values()
            .any(|session| session.matches_transport_route(route))
    }

    /// Close the connection to the host of `endpoint` while holding its host lock, unless a
    /// committed session uses it or it is already closed.
    async fn close_unused_connection_locked(
        &self,
        _host_guard: &HostLockGuard,
        endpoint: &SshEndpoint,
    ) -> Result<bool, SshError> {
        let key = host_key(endpoint);
        let should_close = {
            let state = self.lock_state();
            let in_use = state
                .sessions
                .values()
                .any(|session| session.endpoint.is_same_host(endpoint));
            !in_use && state.connected_hosts.contains(&key)
        };
        if !should_close {
            return Ok(false);
        }
        self.config.transport.close_connection(endpoint).await?;
        self.lock_state().connected_hosts.remove(&key);
        Ok(true)
    }

    /// Start the `requested` forwards that are not `active` yet, tracking each in-flight and
    /// started forward in `cleanup`. On error or cancellation, leaving `cleanup` armed queues
    /// teardown for [`Self::drain_pending_cleanup`].
    pub(super) async fn start_forwards_locked(
        &self,
        _host_guard: &HostLockGuard,
        route: TransportRoute<'_>,
        active: &[SshPortForward],
        requested: &[SshPortForward],
        cleanup: &mut PendingCleanupGuard,
    ) -> Result<(), SshError> {
        for forward in requested {
            if active.contains(forward) || cleanup.started_forwards().contains(forward) {
                continue;
            }
            cleanup.begin_forward(forward.clone());
            if let Err(error) = self
                .config
                .transport
                .start_forward_with_auth_and_proxy_jump(
                    route.endpoint,
                    route.auth,
                    route.proxy_jump,
                    forward,
                    self.config.forward_policy,
                )
                .await
            {
                cleanup.clear_in_flight_forward();
                return Err(error);
            }
            cleanup.finish_forward();
        }
        Ok(())
    }

    /// Stop queued forwards that no active session on the host lists while holding its host lock,
    /// advancing `guard` after each forward completes so cancellation re-queues any unstopped
    /// ones. One that fails to stop must not keep the others open.
    async fn drain_unused_forwards_locked(
        &self,
        _host_guard: &HostLockGuard,
        guard: &mut DrainCleanupGuard,
    ) {
        if guard.remaining_forwards.is_empty() {
            return;
        }
        let is_connected = self
            .lock_state()
            .connected_hosts
            .contains(&host_key(&guard.endpoint));
        if !is_connected {
            guard.remaining_forwards.clear();
            return;
        }
        while let Some((ep, auth, proxy_jump, forward)) = guard.remaining_forwards.front().cloned()
        {
            let route = TransportRoute {
                endpoint: &ep,
                auth: &auth,
                proxy_jump: &proxy_jump,
            };
            if !self.is_forward_in_use(route, &forward) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best effort; closing the connection ends every forward"
                )]
                let _ = self
                    .config
                    .transport
                    .stop_forward_with_auth_and_proxy_jump(&ep, &auth, &proxy_jump, &forward)
                    .await;
            }
            guard.remaining_forwards.pop_front();
        }
    }

    /// Drain queued host cleanup work while holding the host lock, propagating a close error so
    /// a `disconnect` caller observes transport teardown failures while re-queuing unfinished
    /// work on error or cancellation.
    pub(super) async fn drain_pending_cleanup(
        &self,
        host_guard: &HostLockGuard,
        endpoint: &SshEndpoint,
    ) -> Result<(), SshError> {
        let key = host_key(endpoint);
        loop {
            let pending = self.lock_state().pending_cleanup.remove(&key);
            let Some(pending) = pending else {
                break;
            };
            let mut guard = DrainCleanupGuard::new(&self.state, pending);
            self.drain_unused_forwards_locked(host_guard, &mut guard)
                .await;
            let closed_host = if guard.close_if_unused {
                let closed = self
                    .close_unused_connection_locked(host_guard, &guard.endpoint)
                    .await?;
                guard.close_if_unused = false;
                closed
            } else {
                false
            };
            if closed_host {
                guard.remaining_auths.clear();
            } else {
                while let Some((ep, auth, proxy_jump)) = guard.remaining_auths.front().cloned() {
                    let route = TransportRoute {
                        endpoint: &ep,
                        auth: &auth,
                        proxy_jump: &proxy_jump,
                    };
                    if !self.is_session_auth_in_use(route) {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort teardown of disconnected sibling credential master while other sessions remain open on host"
                        )]
                        let _ = self
                            .config
                            .transport
                            .close_session_auth_with_proxy_jump(&ep, &auth, &proxy_jump)
                            .await;
                    }
                    guard.remaining_auths.pop_front();
                }
            }
        }
        Ok(())
    }

    /// Best-effort variant of [`Self::drain_pending_cleanup`] for callers whose primary result
    /// must not be replaced by a sibling disconnect's close error.
    pub(super) async fn drain_pending_cleanup_best_effort(
        &self,
        host_guard: &HostLockGuard,
        endpoint: &SshEndpoint,
    ) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup; if close_connection fails, close_if_unused is re-queued for the waiting disconnect"
        )]
        let _ = self.drain_pending_cleanup(host_guard, endpoint).await;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        task::{Context, Waker},
    };

    use super::*;
    use crate::SshToolConfig;

    #[test]
    fn session_instance_ids_increment_monotonically_and_fail_closed_on_overflow() {
        let mut state = SessionState::default();
        assert_eq!(
            state.next_instance_id().expect("first"),
            SessionInstanceId(1)
        );
        assert_eq!(
            state.next_instance_id().expect("second"),
            SessionInstanceId(2)
        );

        state.last_instance_id = u64::MAX;
        let err = state
            .next_instance_id()
            .expect_err("must fail closed on overflow");
        assert!(matches!(err, SshError::Transport(_)), "{err:?}");
        assert_eq!(state.last_instance_id, u64::MAX);
    }

    #[tokio::test]
    async fn host_locks_are_cleaned_up_after_release_and_cancelled_wait() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let tool = SshTool::new(SshToolConfig::new(tmp.path()));
        let endpoint = SshEndpoint {
            host: "h.example".to_owned(),
            username: None,
            port: 22,
            explicit_port: false,
        };

        let first = tool.lock_host(&endpoint).await;
        assert_eq!(tool.lock_state().host_locks.len(), 1);

        // Queue a second waiter and drop its future before the first lock is released.
        {
            let waiter = tool.lock_host(&endpoint);
            tokio::pin!(waiter);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(
                waiter.as_mut().poll(&mut cx).is_pending(),
                "second lock_host must wait while first guard is held"
            );
        }
        assert_eq!(tool.lock_state().host_locks.len(), 1);

        drop(first);
        assert!(
            tool.lock_state().host_locks.is_empty(),
            "idle host lock entry must be pruned once all holders and waiters drop"
        );
    }
}
