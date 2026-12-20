//! Which devices are attached, and the idle connections that reach them.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::extract::ws::WebSocket;
use futures_util::SinkExt;
use tokio::sync::mpsc;

use super::protocol::RelayMessage;

/// How many idle data connections a device is asked to keep ready.
///
/// Pre-opened so a request does not pay a WebSocket handshake (2–3 RTT) before
/// it can be forwarded; small because each one is a real socket on both ends.
pub const POOL_TARGET: usize = 4;

/// How many pending cross-device signals (direct-connect requests, peer
/// readiness) a device's control session buffers before backpressure kicks
/// in. Small: a device negotiates at most one or two direct connections at a
/// time in this design.
const SIGNAL_CHANNEL_CAPACITY: usize = 8;

/// A device attached to the relay.
///
/// Held behind an `Arc`: the control session, the pool, and every in-flight
/// request all refer to the same entry, and the data connections cannot be
/// cloned.
#[derive(Debug)]
pub struct Device {
    /// Relay-assigned identifier; also the routing key in `/d/<id>/…`.
    pub id: String,
    /// Optional label the device supplied, for operator-facing logs.
    pub label: Option<String>,
    /// This device's address as the relay observed it on the control
    /// connection — set once at attach time, never mutated afterward.
    pub reflexive_addr: SocketAddr,
    /// Random, relay-generated, unique to this one attachment.
    ///
    /// A named device keeps its `id` across attachments, so the id alone cannot
    /// say *which* attachment a data connection belongs to. When a second
    /// process attaches under the same name, a data connection the first one
    /// was already opening would otherwise join the second one's pool, and a
    /// request addressed to the device would be answered by the process that
    /// was replaced. Sent to the device in `Enrolled` and echoed in `Attach`.
    pub attach_id: String,
    attached_at: Instant,
    last_seen: Mutex<Instant>,
    exchanges: Mutex<Exchanges>,
    pool_tx: mpsc::Sender<WebSocket>,
    pool_rx: tokio::sync::Mutex<mpsc::Receiver<WebSocket>>,
    refill_tx: mpsc::Sender<()>,
    signal_tx: mpsc::Sender<RelayMessage>,
    retired: Mutex<Option<Retirement>>,
    retired_notify: tokio::sync::Notify,
}

/// Why the registry stopped routing to an attachment.
///
/// Delivered to the attachment's own control session, which is the only thing
/// that can tell the device. Without it the registry and the session disagree
/// silently: the session keeps acknowledging heartbeats for an entry no request
/// can reach any more, so the device has no reason to reconnect and stays
/// unreachable for as long as it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retirement {
    /// Another attachment took the same name.
    Superseded,
    /// Heartbeats stopped arriving for longer than the timeout.
    Evicted,
}

/// How long this device has been taking to answer proxied requests.
///
/// **What one measurement covers, exactly**: from the moment the relay hands a
/// request to the device's socket to the moment it has finished reading the
/// answer. That is transfer time and the device's own processing *added
/// together*, and it does not come apart here — `send` returns as soon as the
/// socket buffer accepts the frame, so the relay never observes the two
/// separately. A number from this says how long the device took to answer, not
/// how fast the link to it is.
///
/// Waiting for a free connection from the pool is deliberately outside it: that
/// is the relay's own queueing, not the device's.
#[derive(Debug, Default, Clone, Copy)]
struct Exchanges {
    count: u64,
    total_ms: u64,
    last_ms: u64,
    slowest_ms: u64,
}

/// Why [`Device::signal`] could not deliver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalRefused {
    /// The control session's queue is full — it is not keeping up.
    Full,
    /// The control session has ended.
    Closed,
}

impl Device {
    /// Record how long one proxied exchange with this device took.
    pub fn record_exchange(&self, elapsed: Duration) {
        let ms = elapsed.as_millis().min(u64::MAX as u128) as u64;
        if let Ok(mut exchanges) = self.exchanges.lock() {
            exchanges.count = exchanges.count.saturating_add(1);
            exchanges.total_ms = exchanges.total_ms.saturating_add(ms);
            exchanges.last_ms = ms;
            exchanges.slowest_ms = exchanges.slowest_ms.max(ms);
        }
    }

    /// What the relay knows of this attachment, as of now.
    pub fn summary(&self) -> DeviceSummary {
        let measured = self
            .exchanges
            .lock()
            .ok()
            .map(|exchanges| *exchanges)
            .filter(|exchanges| exchanges.count > 0);
        DeviceSummary {
            id: self.id.clone(),
            label: self.label.clone(),
            attached_secs: self.attached_at.elapsed().as_secs(),
            last_seen_secs: self
                .last_seen
                .lock()
                .map(|seen| seen.elapsed().as_secs())
                .unwrap_or_default(),
            idle_connections: self.idle_connections(),
            exchanges: measured.map(|e| e.count),
            last_exchange_ms: measured.map(|e| e.last_ms),
            mean_exchange_ms: measured.map(|e| e.total_ms / e.count),
            slowest_exchange_ms: measured.map(|e| e.slowest_ms),
        }
    }

    /// Whether the device has missed heartbeats for longer than `timeout`.
    pub fn is_stale(&self, timeout: Duration) -> bool {
        self.last_seen
            .lock()
            .map(|seen| seen.elapsed() > timeout)
            .unwrap_or(false)
    }

    /// Wait until the registry stops routing to this attachment.
    ///
    /// Resolves at once if that has already happened. Meant for one waiter —
    /// the control session that owns the attachment.
    pub async fn retired(&self) -> Retirement {
        loop {
            if let Some(why) = self.retirement() {
                return why;
            }
            self.retired_notify.notified().await;
        }
    }

    /// Why this attachment was retired, if it has been.
    pub fn retirement(&self) -> Option<Retirement> {
        self.retired.lock().ok().and_then(|why| *why)
    }

    /// Mark this attachment retired and wake its control session. The first
    /// reason wins; a later one changes nothing.
    fn retire(&self, why: Retirement) {
        if let Ok(mut retired) = self.retired.lock() {
            if retired.is_none() {
                *retired = Some(why);
            }
        }
        // `notify_one` stores a permit when nobody is waiting yet, so a session
        // that reaches its `select!` only after this still wakes.
        self.retired_notify.notify_one();
    }

    /// Record that the device is alive.
    pub fn touch(&self) {
        if let Ok(mut seen) = self.last_seen.lock() {
            *seen = Instant::now();
        }
    }

    /// Deliver a message to whichever control session owns this device.
    ///
    /// Non-blocking: unlike a heartbeat or a pool refill, this is not naturally
    /// retried, but blocking here would let one wedged control session (whoever
    /// owns this device) stall an unrelated device's control session that is
    /// trying to deliver to it. A full or closed channel is reported to the
    /// caller instead, so it can answer with `RelayMessage::DirectUnavailable`.
    ///
    /// The message is not handed back on failure: no caller resends it, and
    /// carrying it made the error as large as the biggest protocol message.
    pub fn signal(&self, msg: RelayMessage) -> Result<(), SignalRefused> {
        self.signal_tx.try_send(msg).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => SignalRefused::Full,
            mpsc::error::TrySendError::Closed(_) => SignalRefused::Closed,
        })
    }

    /// Offer a freshly opened data connection to the pool.
    ///
    /// Returns the connection back if the pool is full, so the caller can close
    /// it rather than leak it.
    pub async fn offer(&self, conn: WebSocket) -> Option<WebSocket> {
        match self.pool_tx.try_send(conn) {
            Ok(()) => None,
            Err(mpsc::error::TrySendError::Full(conn)) => Some(conn),
            Err(mpsc::error::TrySendError::Closed(conn)) => Some(conn),
        }
    }

    /// How many data connections are waiting in the pool.
    ///
    /// Read from the sending half's spare capacity, so it neither locks the
    /// pool nor waits on a request holding it.
    pub fn idle_connections(&self) -> usize {
        self.pool_tx.max_capacity() - self.pool_tx.capacity()
    }

    /// Take an idle data connection, waiting up to `timeout` for one.
    ///
    /// Asks the device to open a replacement first: the request that consumes a
    /// connection is exactly the event that makes the pool one short.
    pub async fn take(&self, timeout: Duration) -> Option<WebSocket> {
        let _ = self.refill_tx.try_send(());
        let mut rx = self.pool_rx.lock().await;
        tokio::time::timeout(timeout, rx.recv())
            .await
            .ok()
            .flatten()
    }

    /// Close every idle connection currently sitting in the pool and ask for
    /// replacements. Returns how many were recycled.
    ///
    /// A connection waiting here for its first request carries no traffic at
    /// all — see [`super::DEFAULT_POOL_RECYCLE_INTERVAL`] for why that makes
    /// it vulnerable to exactly what the control channel's heartbeat defends
    /// against. Draining with `try_recv` rather than `recv` is what keeps this
    /// non-blocking: an empty pool recycles zero and returns immediately.
    pub async fn recycle_idle_pool(&self) -> usize {
        let mut rx = self.pool_rx.lock().await;
        let mut recycled = 0usize;
        while let Ok(mut conn) = rx.try_recv() {
            let _ = conn.close().await;
            recycled += 1;
        }
        drop(rx);
        for _ in 0..recycled {
            let _ = self.refill_tx.try_send(());
        }
        recycled
    }
}

/// A point-in-time view of an attached device.
///
/// Separate from [`Device`] because a device owns its data connections and
/// therefore cannot be cloned or serialized; this is what an operator asking
/// "what is attached right now?" actually needs.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeviceSummary {
    /// Routing key used in `/d/<id>/…`.
    pub id: String,
    /// Label the device supplied, if any.
    pub label: Option<String>,
    /// Seconds since the device attached.
    pub attached_secs: u64,
    /// Seconds since its last heartbeat.
    pub last_seen_secs: u64,
    /// Data connections waiting in its pool right now, ready for a request.
    ///
    /// Each proxied request takes one and asks the device for a replacement.
    /// A device whose count sits at zero answers `503 no data connection
    /// available` after a wait — seen here before a caller meets it, which is
    /// the point: a device whose replacements are being refused (a rate limit
    /// on its outbound address, for one) still heartbeats and looks attached.
    pub idle_connections: usize,
    /// Proxied exchanges measured so far, absent until there has been one.
    ///
    /// Absent rather than zero: a device nothing has called yet has no timing,
    /// and a `0` there reads as "answers instantly".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exchanges: Option<u64>,
    /// How long the most recent exchange took, in milliseconds.
    ///
    /// Transfer *and* the device's own processing together — see [`Exchanges`].
    /// Splitting them is not possible from the relay's side.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_exchange_ms: Option<u64>,
    /// Mean over every exchange since this device attached, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mean_exchange_ms: Option<u64>,
    /// The slowest single exchange since this device attached, in milliseconds.
    ///
    /// Kept alongside the mean because the mean hides exactly the case an
    /// operator is looking for: an occasional very slow answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slowest_exchange_ms: Option<u64>,
}

/// How a connection to the relay ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ended {
    /// The device closed it, or the connection broke.
    Closed,
    /// The relay gave it up after [`HEARTBEAT_TIMEOUT`](super::HEARTBEAT_TIMEOUT)
    /// of silence.
    Silent,
    /// The same name attached again, which usually is the device itself coming
    /// back before the relay noticed it was gone.
    Replaced,
}

/// One connection of a device, as the status page shows it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnectionStatus {
    /// How long ago it began.
    pub began_secs_ago: u64,
    /// How long ago it ended; `None` while it lasts.
    pub ended_secs_ago: Option<u64>,
    /// How it ended; `None` while it lasts.
    pub ended: Option<Ended>,
}

/// A device the relay has seen since it started, attached or not.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeviceStatus {
    /// Whether it is attached now.
    pub connected: bool,
    /// The address the relay saw it connect from, last time.
    pub address: String,
    /// Its connections, the latest first.
    pub connections: Vec<ConnectionStatus>,
    /// What the relay knows of the latest one: as of now while it lasts, as of
    /// its end after that.
    #[serde(flatten)]
    pub summary: DeviceSummary,
}

/// How long an ended connection is remembered.
const HISTORY: Duration = Duration::from_secs(24 * 60 * 60);
/// The most connections remembered of one device, and the most devices
/// remembered that are gone. Both are far past ordinary use: they bound what a
/// device that reconnects without pause, or under ever new names, can hold here.
const HISTORY_CONNECTIONS: usize = 256;
const HISTORY_DEVICES: usize = 512;

/// What is remembered of one name.
///
/// Values and not the `Device`: that one owns its pooled sockets, and keeping it
/// would keep them.
#[derive(Debug)]
struct Seen {
    address: SocketAddr,
    summary: DeviceSummary,
    /// Oldest first; only the last one can still be going on.
    connections: VecDeque<(Instant, Option<(Instant, Ended)>)>,
}

impl Seen {
    /// Forget what is too old or too much, but never the latest connection: it
    /// is what says since when a device has been gone.
    fn trim(&mut self) {
        while self.connections.len() > HISTORY_CONNECTIONS
            || (self.connections.len() > 1
                && matches!(self.connections[0].1, Some((at, _)) if at.elapsed() > HISTORY))
        {
            self.connections.pop_front();
        }
    }

    fn gone_since(&self) -> Option<Instant> {
        self.connections.back()?.1.map(|(at, _)| at)
    }
}

/// Handles handed to the control session that owns a device.
#[derive(Debug)]
pub struct DeviceHandles {
    /// The registered device.
    pub device: Arc<Device>,
    /// Fires whenever the pool wants another data connection.
    pub refill_rx: mpsc::Receiver<()>,
    /// Fires when another device asks the relay to forward it something.
    pub signal_rx: mpsc::Receiver<RelayMessage>,
}

/// Thread-safe set of attached devices.
///
/// Mirrors [`crate::session::SessionStore`]: an `RwLock<HashMap<_, _>>` rather
/// than a concurrent-map dependency, since reads dominate and the map is small.
#[derive(Debug, Clone, Default)]
pub struct DeviceRegistry {
    devices: Arc<RwLock<HashMap<String, Arc<Device>>>>,
    /// Changed only while `devices` is held, so that the two agree.
    seen: Arc<Mutex<HashMap<String, Seen>>>,
}

impl DeviceRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a device under `id`, replacing any previous entry for it.
    ///
    /// A replaced entry is retired as [`Retirement::Superseded`], which is how
    /// its control session learns that it no longer owns the name.
    pub fn attach(
        &self,
        id: impl Into<String>,
        label: Option<String>,
        reflexive_addr: SocketAddr,
    ) -> DeviceHandles {
        let id = id.into();
        let (pool_tx, pool_rx) = mpsc::channel(POOL_TARGET);
        let (refill_tx, refill_rx) = mpsc::channel(POOL_TARGET);
        let (signal_tx, signal_rx) = mpsc::channel(SIGNAL_CHANNEL_CAPACITY);

        let device = Arc::new(Device {
            id: id.clone(),
            label,
            reflexive_addr,
            attach_id: crate::security::generate_api_key(),
            attached_at: Instant::now(),
            last_seen: Mutex::new(Instant::now()),
            exchanges: Mutex::new(Exchanges::default()),
            pool_tx,
            pool_rx: tokio::sync::Mutex::new(pool_rx),
            refill_tx,
            signal_tx,
            retired: Mutex::new(None),
            retired_notify: tokio::sync::Notify::new(),
        });

        let replaced = self.devices.write().ok().and_then(|mut devices| {
            let replaced = devices.insert(id, Arc::clone(&device));
            if let Some(replaced) = &replaced {
                self.record_end(replaced, Ended::Replaced);
            }
            self.record_start(&device);
            replaced
        });
        if let Some(replaced) = replaced {
            replaced.retire(Retirement::Superseded);
        }
        DeviceHandles {
            device,
            refill_rx,
            signal_rx,
        }
    }

    /// Detach this attachment, e.g. when its control connection closes.
    ///
    /// Takes the attachment rather than its id, and removes the entry only if
    /// it is still this one. A name outlives any one attachment: when a second
    /// process attaches under it, the first one's control session is still
    /// running, and when that session ends, removing by name would take the
    /// *second* process off the relay — with nothing telling it so, since its
    /// own connection is still open.
    pub fn detach(&self, device: &Arc<Device>) -> bool {
        self.devices
            .write()
            .map(|mut devices| match devices.get(&device.id) {
                Some(current) if Arc::ptr_eq(current, device) => {
                    devices.remove(&device.id);
                    self.record_end(device, Ended::Closed);
                    true
                }
                _ => false,
            })
            .unwrap_or(false)
    }

    fn record_start(&self, device: &Device) {
        let Ok(mut seen) = self.seen.lock() else {
            return;
        };
        let entry = seen.entry(device.id.clone()).or_insert_with(|| Seen {
            address: device.reflexive_addr,
            summary: device.summary(),
            connections: VecDeque::new(),
        });
        entry.address = device.reflexive_addr;
        entry.connections.push_back((device.attached_at, None));
        entry.trim();

        let gone = seen.values().filter(|s| s.gone_since().is_some()).count();
        if gone > HISTORY_DEVICES {
            let longest = seen
                .iter()
                .filter_map(|(id, s)| Some((s.gone_since()?, id.clone())))
                .min();
            if let Some((_, id)) = longest {
                seen.remove(&id);
            }
        }
    }

    fn record_end(&self, device: &Device, how: Ended) {
        let Ok(mut seen) = self.seen.lock() else {
            return;
        };
        if let Some(entry) = seen.get_mut(&device.id) {
            entry.summary = device.summary();
            if let Some(last) = entry.connections.back_mut() {
                last.1 = Some((Instant::now(), how));
            }
        }
    }

    /// Forget a name that is not attached.
    ///
    /// For a device that claimed none: its id was made for that one connection
    /// and does not come back, so each reconnect would leave another device
    /// that seems to be missing.
    pub fn forget(&self, id: &str) {
        if let (Ok(devices), Ok(mut seen)) = (self.devices.write(), self.seen.lock()) {
            if !devices.contains_key(id) {
                seen.remove(id);
            }
        }
    }

    /// Every device seen since the relay started, by name.
    pub fn status(&self) -> Vec<DeviceStatus> {
        let (Ok(devices), Ok(mut seen)) = (self.devices.read(), self.seen.lock()) else {
            return Vec::new();
        };
        let mut all: Vec<DeviceStatus> = seen
            .iter_mut()
            .map(|(id, seen)| {
                seen.trim();
                let attached = devices.get(id);
                DeviceStatus {
                    connected: attached.is_some(),
                    address: super::forwarded::shown(seen.address),
                    connections: seen
                        .connections
                        .iter()
                        .rev()
                        .map(|(began, ended)| ConnectionStatus {
                            began_secs_ago: began.elapsed().as_secs(),
                            ended_secs_ago: ended.map(|(at, _)| at.elapsed().as_secs()),
                            ended: ended.map(|(_, how)| how),
                        })
                        .collect(),
                    summary: attached
                        .map_or_else(|| seen.summary.clone(), |device| device.summary()),
                }
            })
            .collect();
        all.sort_by(|a, b| a.summary.id.cmp(&b.summary.id));
        all
    }

    /// Look up an attached device.
    pub fn get(&self, id: &str) -> Option<Arc<Device>> {
        Some(Arc::clone(self.devices.read().ok()?.get(id)?))
    }

    /// Record a heartbeat. Returns `false` if the device is not attached.
    pub fn touch(&self, id: &str) -> bool {
        match self.get(id) {
            Some(device) => {
                device.touch();
                true
            }
            None => false,
        }
    }

    /// Snapshot of every attached device, newest attachment first.
    pub fn list(&self) -> Vec<DeviceSummary> {
        let mut devices: Vec<DeviceSummary> = match self.devices.read() {
            Ok(devices) => devices.values().map(|device| device.summary()).collect(),
            Err(_) => Vec::new(),
        };
        devices.sort_by_key(|device| device.attached_secs);
        devices
    }

    /// Number of attached devices.
    pub fn count(&self) -> usize {
        self.devices.read().map(|d| d.len()).unwrap_or(0)
    }

    /// Drop devices that have not been heard from within `timeout`.
    ///
    /// A half-open connection (the peer vanished without a close frame) is
    /// indistinguishable from an idle one at the socket level, so staleness is
    /// judged from heartbeats.
    ///
    /// An evicted attachment is retired as [`Retirement::Evicted`]: a heartbeat
    /// that was only late would otherwise find its session still open and still
    /// acknowledging, and the device would never learn it had to reattach.
    pub fn evict_stale(&self, timeout: Duration) -> Vec<String> {
        let mut evicted = Vec::new();
        if let Ok(mut devices) = self.devices.write() {
            devices.retain(|id, device| {
                let keep = !device.is_stale(timeout);
                if !keep {
                    self.record_end(device, Ended::Silent);
                    device.retire(Retirement::Evicted);
                    evicted.push(id.clone());
                }
                keep
            });
        }
        evicted
    }

    /// Recycle idle pool connections across every attached device.
    ///
    /// See [`Device::recycle_idle_pool`]. Returns how many were recycled in
    /// total, so a caller can log it.
    ///
    /// Collects the attached `Arc<Device>`s and drops the registry lock
    /// before awaiting anything: a `std::sync::RwLock` guard held across an
    /// `.await` would block every other reader for as long as recycling
    /// takes, and recycling is the one thing here that talks to the network.
    pub async fn recycle_idle_pools(&self) -> usize {
        let devices: Vec<Arc<Device>> = match self.devices.read() {
            Ok(devices) => devices.values().cloned().collect(),
            Err(_) => return 0,
        };
        let mut total = 0;
        for device in devices {
            total += device.recycle_idle_pool().await;
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> SocketAddr {
        "127.0.0.1:9".parse().unwrap()
    }

    #[tokio::test]
    async fn attach_and_get() {
        let registry = DeviceRegistry::new();
        let handles = registry.attach("dev-1", Some("build-box".into()), addr());

        assert_eq!(handles.device.id, "dev-1");
        assert_eq!(registry.count(), 1);
        assert_eq!(
            registry.get("dev-1").unwrap().label.as_deref(),
            Some("build-box")
        );
        assert!(registry.get("nope").is_none());
    }

    #[tokio::test]
    async fn detach_removes_the_device() {
        let registry = DeviceRegistry::new();
        let handles = registry.attach("dev-1", None, addr());

        assert!(registry.detach(&handles.device));
        assert!(!registry.detach(&handles.device));
        assert_eq!(registry.count(), 0);
    }

    #[tokio::test]
    async fn detaching_a_replaced_attachment_leaves_its_replacement_attached() {
        let registry = DeviceRegistry::new();
        let old = registry.attach("dev-1", None, addr());
        let new = registry.attach("dev-1", None, addr());

        assert!(
            !registry.detach(&old.device),
            "the old attachment no longer owns the name"
        );
        let current = registry.get("dev-1").expect("the replacement stays");
        assert!(Arc::ptr_eq(&current, &new.device));
    }

    #[tokio::test]
    async fn a_replaced_attachment_is_told_it_was_superseded() {
        let registry = DeviceRegistry::new();
        let old = registry.attach("dev-1", None, addr());
        let new = registry.attach("dev-1", None, addr());

        let why = tokio::time::timeout(Duration::from_secs(5), old.device.retired())
            .await
            .expect("the retirement was signalled before anyone waited");
        assert_eq!(why, Retirement::Superseded);
        assert_eq!(new.device.retirement(), None);
        assert_ne!(old.device.attach_id, new.device.attach_id);
    }

    #[tokio::test]
    async fn an_evicted_attachment_is_told_it_was_evicted() {
        let registry = DeviceRegistry::new();
        let handles = registry.attach("dev-1", None, addr());

        registry.evict_stale(Duration::ZERO);

        let why = tokio::time::timeout(Duration::from_secs(5), handles.device.retired())
            .await
            .expect("the retirement was signalled before anyone waited");
        assert_eq!(why, Retirement::Evicted);
    }

    /// Each way of leaving is told apart, and a device that is gone stays in
    /// the status with what was known of it.
    #[tokio::test]
    async fn status_remembers_how_each_connection_ended() {
        let registry = DeviceRegistry::new();
        let _first = registry.attach("box", None, addr());
        let second = registry.attach("box", None, addr());
        second.device.record_exchange(Duration::from_millis(7));
        registry.detach(&second.device);
        let third = registry.attach("box", Some("desk".into()), addr());

        let now = registry.status();
        assert!(now[0].connected);
        assert_eq!(now[0].summary.label.as_deref(), Some("desk"));
        let how: Vec<_> = now[0].connections.iter().map(|c| c.ended).collect();
        assert_eq!(how, [None, Some(Ended::Closed), Some(Ended::Replaced)]);

        third.device.record_exchange(Duration::from_millis(9));
        std::thread::sleep(Duration::from_millis(5));
        registry.evict_stale(Duration::from_millis(1));
        // Its session ends after the eviction and detaches in its turn.
        registry.detach(&third.device);
        let gone = registry.status();
        assert!(!gone[0].connected);
        assert_eq!(gone[0].connections[0].ended, Some(Ended::Silent));
        assert_eq!(gone[0].summary.last_exchange_ms, Some(9));
    }

    #[tokio::test]
    async fn what_status_remembers_is_bounded() {
        let registry = DeviceRegistry::new();
        for _ in 0..HISTORY_CONNECTIONS + 20 {
            registry.attach("busy", None, addr());
        }
        assert_eq!(registry.status()[0].connections.len(), HISTORY_CONNECTIONS);

        for n in 0..HISTORY_DEVICES + 20 {
            let handles = registry.attach(format!("d{n}"), None, addr());
            registry.detach(&handles.device);
        }
        let status = registry.status();
        assert!(status.len() <= HISTORY_DEVICES + 2, "{}", status.len());
        assert!(status.iter().any(|d| d.connected), "the attached one stays");
        assert!(!status.iter().any(|d| d.summary.id == "d0"));
    }

    #[tokio::test]
    async fn only_a_name_that_is_not_attached_is_forgotten() {
        let registry = DeviceRegistry::new();
        let handles = registry.attach("once", None, addr());
        registry.forget("once");
        assert_eq!(registry.status().len(), 1);
        registry.detach(&handles.device);
        registry.forget("once");
        assert!(registry.status().is_empty());
    }

    #[tokio::test]
    async fn touch_only_succeeds_for_attached_devices() {
        let registry = DeviceRegistry::new();
        registry.attach("dev-1", None, addr());

        assert!(registry.touch("dev-1"));
        assert!(!registry.touch("dev-2"));
    }

    #[tokio::test]
    async fn stale_devices_are_evicted() {
        let registry = DeviceRegistry::new();
        registry.attach("fresh", None, addr());

        // Zero timeout: everything already attached counts as stale.
        let evicted = registry.evict_stale(Duration::ZERO);
        assert_eq!(evicted, vec!["fresh".to_string()]);
        assert_eq!(registry.count(), 0);
    }

    #[tokio::test]
    async fn a_heartbeat_keeps_a_device_attached() {
        let registry = DeviceRegistry::new();
        registry.attach("dev-1", None, addr());
        registry.touch("dev-1");

        assert!(registry.evict_stale(Duration::from_secs(60)).is_empty());
        assert_eq!(registry.count(), 1);
    }

    #[tokio::test]
    async fn reattaching_replaces_the_previous_entry() {
        let registry = DeviceRegistry::new();
        registry.attach("dev-1", Some("old".into()), addr());
        registry.attach("dev-1", Some("new".into()), addr());

        assert_eq!(registry.count(), 1);
        assert_eq!(registry.get("dev-1").unwrap().label.as_deref(), Some("new"));
    }

    #[tokio::test]
    async fn taking_from_an_empty_pool_times_out_and_asks_for_a_refill() {
        let registry = DeviceRegistry::new();
        let mut handles = registry.attach("dev-1", None, addr());

        let taken = handles.device.take(Duration::from_millis(50)).await;
        assert!(taken.is_none(), "an empty pool must not hand out a socket");
        assert!(
            handles.refill_rx.try_recv().is_ok(),
            "the device should have been asked to open a connection"
        );
    }

    #[tokio::test]
    async fn listing_reports_attached_devices() {
        let registry = DeviceRegistry::new();
        registry.attach("dev-1", Some("build-box".into()), addr());
        registry.attach("dev-2", None, addr());

        let listed = registry.list();
        assert_eq!(listed.len(), 2);
        let first = listed.iter().find(|d| d.id == "dev-1").unwrap();
        assert_eq!(first.label.as_deref(), Some("build-box"));
        assert!(first.attached_secs < 5);
    }

    #[tokio::test]
    async fn listing_an_empty_registry_is_empty() {
        assert!(DeviceRegistry::new().list().is_empty());
    }

    #[tokio::test]
    async fn registry_is_shared_across_clones() {
        let registry = DeviceRegistry::new();
        let clone = registry.clone();
        clone.attach("dev-1", None, addr());

        assert_eq!(registry.count(), 1);
    }

    #[tokio::test]
    async fn a_signal_reaches_the_devices_control_session() {
        let registry = DeviceRegistry::new();
        let mut handles = registry.attach("dev-1", None, addr());

        let delivered = handles
            .device
            .signal(crate::relay::protocol::RelayMessage::HeartbeatAck);

        assert!(delivered.is_ok());
        assert_eq!(
            handles.signal_rx.recv().await,
            Some(crate::relay::protocol::RelayMessage::HeartbeatAck)
        );
    }
}
