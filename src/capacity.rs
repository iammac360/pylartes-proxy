//! Process-lifetime admission. Quotas belong to an operator tenant ID and outlive
//! policy snapshots. A new credential, rule set or generation grants no capacity.
use crate::{
    http::{Failure, Result},
    metrics::Histogram,
    policy::{Limits, Snapshot},
};
use anyhow::ensure;
use serde::Deserialize;
use std::{
    collections::HashMap,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{AcquireError, OwnedSemaphorePermit, Semaphore},
    time::{sleep_until, timeout},
};

/// A guarantee and a cap at once. Idle capacity is never lent to another tenant.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Reserve {
    pub connections: usize,
    pub requests: usize,
    pub dns: usize,
    #[serde(default)]
    pub handshakes: usize,
    #[serde(default)]
    pub buffered_bytes: usize,
    #[serde(default)]
    pub yara: usize,
    #[serde(default)]
    pub clam: usize,
    /// Per engine, as in the global limit.
    #[serde(default)]
    pub waiters: usize,
}
impl Reserve {
    pub fn global(l: &Limits) -> Self {
        Self {
            connections: l.connections,
            requests: l.requests,
            dns: l.dns,
            handshakes: l.handshakes,
            buffered_bytes: l.buffered_bytes,
            yara: l.yara,
            clam: l.clam,
            waiters: l.waiters,
        }
    }
    pub fn within(&self, limits: &Self) -> bool {
        self.dimensions()
            .iter()
            .zip(limits.dimensions())
            .all(|(n, limit)| *n <= limit)
    }
    fn dimensions(&self) -> [usize; 8] {
        [
            self.connections,
            self.requests,
            self.dns,
            self.handshakes,
            self.buffered_bytes,
            self.yara,
            self.clam,
            self.waiters,
        ]
    }
}

/// The tenant's permit and the matching permit under the global ceiling.
/// Fields drop in declaration order. The global permit must go first, or a tenant
/// could re-enter while its old global unit is still held and take another's.
#[derive(Debug)]
pub struct Permits {
    _global: OwnedSemaphorePermit,
    _tenant: OwnedSemaphorePermit,
}

pub struct Gate {
    permits: Arc<Semaphore>,
    limit: usize,
    refused: AtomicU64,
    /// Admissions denied at this level or by its counterpart. On the global gate
    /// this totals all tenants and survives their removal.
    denied: AtomicU64,
}
impl Gate {
    pub fn new(limit: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(limit)),
            limit,
            refused: AtomicU64::new(0),
            denied: AtomicU64::new(0),
        }
    }
    pub fn limit(&self) -> usize {
        self.limit
    }
    pub fn used(&self) -> usize {
        self.limit - self.permits.available_permits()
    }
    pub fn enter(&self, n: usize) -> Result<OwnedSemaphorePermit> {
        u32::try_from(n)
            .ok()
            .and_then(|n| self.permits.clone().try_acquire_many_owned(n).ok())
            .ok_or_else(|| {
                self.refused.fetch_add(1, Relaxed);
                Failure(503)
            })
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "used": self.used(), "limit": self.limit, "refused": self.refused.load(Relaxed),
        })
    }
    /// For gates entered through `admit`, the only place that counts denials.
    fn admission(&self) -> serde_json::Value {
        let mut row = self.json();
        row["denied"] = self.denied.load(Relaxed).into();
        row
    }
}
/// Never blocks. A refusal by either side leaves both unchanged.
pub fn admit(tenant: &Gate, global: &Gate, n: usize) -> Result<Permits> {
    let both = || {
        let own = tenant.enter(n)?;
        Ok(Permits {
            _global: global.enter(n)?,
            _tenant: own,
        })
    };
    both().inspect_err(|_| {
        tenant.denied.fetch_add(1, Relaxed);
        global.denied.fetch_add(1, Relaxed);
    })
}

pub struct Pool {
    pub active: Gate,
    pub waiting: Gate,
    expired: AtomicU64,
    /// Time spent queued, also when the waiter expires or is cancelled.
    wait: Histogram,
}
impl Pool {
    fn new(active: usize, waiting: usize) -> Self {
        Self {
            active: Gate::new(active),
            waiting: Gate::new(waiting),
            expired: AtomicU64::new(0),
            wait: Histogram::default(),
        }
    }
    /// Bounded FIFO within the tenant. Dropping the future leaves the queue.
    pub async fn enter(&self, global: &Self, budget: Duration) -> Result<Permits> {
        if let Ok(own) = self.active.permits.clone().try_acquire_owned()
            && let Ok(all) = global.active.enter(1)
        {
            return Ok(Permits {
                _global: all,
                _tenant: own,
            });
        }
        let _queued = admit(&self.waiting, &global.waiting, 1)?;
        let _waited = (self.wait.timer(), global.wait.timer());
        let end = Instant::now() + budget;
        let both = timeout(budget, async {
            let own = self.active.permits.clone().acquire_owned().await?;
            // Reservations leave a free unit here, so a wait counts as a refusal.
            let all = match global.active.enter(1) {
                Ok(all) => all,
                Err(_) => global.active.permits.clone().acquire_owned().await?,
            };
            Ok::<_, AcquireError>(Permits {
                _global: all,
                _tenant: own,
            })
        })
        .await;
        match both {
            // A late wake-up can find a permit after the deadline has passed.
            Ok(Ok(permits)) if Instant::now() < end => Ok(permits),
            _ => {
                self.expired.fetch_add(1, Relaxed);
                global.expired.fetch_add(1, Relaxed);
                Err(Failure(503))
            }
        }
    }
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "active": self.active.json(), "waiting": self.waiting.admission(),
            "expired": self.expired.load(Relaxed), "wait": self.wait,
        })
    }
}

/// Admission of sockets that have no tenant yet. Without a free permit a socket
/// waits in a bounded queue, and with a full queue it closes.
pub struct Door {
    pub active: Gate,
    pub waiting: Gate,
    patience: Duration,
    /// Sockets that took a place in the queue.
    queued: AtomicU64,
    expired: AtomicU64,
    abandoned: AtomicU64,
    /// Time spent queued, however the wait ended.
    wait: Histogram,
}
/// A permit, or a place in the queue, with the time of arrival.
pub enum Ticket {
    Admitted(OwnedSemaphorePermit, Instant),
    Queued(OwnedSemaphorePermit, Instant),
}
impl Ticket {
    pub fn arrived(&self) -> Instant {
        let (Self::Admitted(_, at) | Self::Queued(_, at)) = self;
        *at
    }
}
impl Door {
    pub fn new(active: usize, waiting: usize, patience: Duration) -> Self {
        Self {
            active: Gate::new(active),
            waiting: Gate::new(waiting),
            patience,
            queued: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            abandoned: AtomicU64::new(0),
            wait: Histogram::default(),
        }
    }
    /// Never blocks, so the accept loop keeps serving signals and reloads.
    pub fn arrive(&self) -> Result<Ticket> {
        // Released permits go to the queue first. A newcomer finds none then.
        if let Ok(permit) = self.active.permits.clone().try_acquire_owned() {
            return Ok(Ticket::Admitted(permit, Instant::now()));
        }
        let place = self.waiting.enter(1)?;
        self.queued.fetch_add(1, Relaxed);
        Ok(Ticket::Queued(place, Instant::now()))
    }
    /// Waits in line until a permit is free, the client is `gone`, the deadline
    /// passes or the door closes. Dropping the future leaves the queue. Returns the
    /// permit and when its time to authenticate began, for which a socket admitted
    /// at once does not wait for its task to run.
    pub async fn admit(
        &self,
        ticket: Ticket,
        gone: impl Future<Output = ()>,
    ) -> Result<(OwnedSemaphorePermit, Instant)> {
        let (_place, arrived) = match ticket {
            Ticket::Admitted(permit, arrived) => return Ok((permit, arrived)),
            Ticket::Queued(place, arrived) => (place, arrived),
        };
        let end = arrived + self.patience;
        let _waited = self.wait.since(arrived);
        let permit = tokio::select! {
            biased;
            () = gone => {
                self.abandoned.fetch_add(1, Relaxed);
                return Err(Failure(0));
            }
            permit = self.active.permits.clone().acquire_owned() => Some(permit.map_err(|_| Failure(0))?),
            () = sleep_until(end.into()) => None,
        };
        let now = Instant::now();
        permit
            .filter(|_| now < end)
            .map(|permit| (permit, now))
            .ok_or_else(|| {
                self.expired.fetch_add(1, Relaxed);
                Failure(503)
            })
    }
    /// Ends every wait at shutdown. Permits already held stay valid.
    pub fn close(&self) {
        self.active.permits.close();
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "used": self.active.used(), "limit": self.active.limit,
            "refused": self.waiting.refused.load(Relaxed),
            "waiting": self.waiting.used(), "waiting_limit": self.waiting.limit,
            "queued": self.queued.load(Relaxed),
            "expired": self.expired.load(Relaxed),
            "abandoned": self.abandoned.load(Relaxed),
            "wait": self.wait,
        })
    }
}

pub struct Quota {
    size: Reserve,
    pub connections: Gate,
    pub requests: Gate,
    pub dns: Gate,
    pub handshakes: Gate,
    pub bytes: Gate,
    pub yara: Pool,
    pub clam: Pool,
    pub admitted: AtomicU64,
    pub completed: AtomicU64,
    /// Sessions of this tenant that ended in a denial or an error.
    pub rejected: AtomicU64,
}
impl Quota {
    pub fn new(size: Reserve) -> Self {
        Self {
            size,
            connections: Gate::new(size.connections),
            requests: Gate::new(size.requests),
            dns: Gate::new(size.dns),
            handshakes: Gate::new(size.handshakes),
            bytes: Gate::new(size.buffered_bytes),
            yara: Pool::new(size.yara, size.waiters),
            clam: Pool::new(size.clam, size.waiters),
            admitted: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
        }
    }
    fn idle(&self) -> bool {
        [
            &self.connections,
            &self.requests,
            &self.dns,
            &self.handshakes,
            &self.bytes,
            &self.yara.active,
            &self.clam.active,
        ]
        .iter()
        .all(|gate| gate.used() == 0)
    }
    /// Operator-only. Labels come from configuration, never from a request.
    pub fn json(&self, name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "admitted": self.admitted.load(Relaxed),
            "completed": self.completed.load(Relaxed),
            "rejected": self.rejected.load(Relaxed),
            "connections": self.connections.admission(),
            "requests": self.requests.admission(),
            "dns": self.dns.admission(),
            "handshakes": self.handshakes.admission(),
            "buffered_bytes": self.bytes.admission(),
            "yara": self.yara.json(),
            "clam": self.clam.json(),
        })
    }
}

/// Accounts for every tenant that is configured or still draining.
#[derive(Default)]
pub struct Ledger(HashMap<String, Arc<Quota>>);
impl Ledger {
    /// Point a candidate at the live quotas, or leave the ledger unchanged.
    pub fn bind(&mut self, next: &mut Snapshot) -> anyhow::Result<()> {
        // A snapshot holds its quota. Detached DNS and scanner work hold permits.
        self.0.retain(|_, q| Arc::strong_count(q) > 1 || !q.idle());
        for t in &next.tenants {
            ensure!(
                self.0.get(&t.name).is_none_or(|q| q.size == t.quota.size),
                "tenant capacity changes require a restart"
            );
        }
        if next.reserved {
            let mut total = [0usize; 8];
            total[0] = next.limits.unauthenticated + next.limits.auth_waiters;
            let draining = self
                .0
                .iter()
                .filter(|(name, _)| !next.tenants.iter().any(|t| t.name == **name))
                .map(|(_, q)| &q.size);
            for size in next.tenants.iter().map(|t| &t.quota.size).chain(draining) {
                for (sum, n) in total.iter_mut().zip(size.dimensions()) {
                    *sum = sum.saturating_add(n);
                }
            }
            ensure!(
                total
                    .iter()
                    .zip(Reserve::global(&next.limits).dimensions())
                    .all(|(sum, limit)| *sum <= limit),
                "tenant reservations exceed global limits"
            );
        }
        for t in &mut next.tenants {
            t.quota = self
                .0
                .entry(t.name.clone())
                .or_insert_with(|| t.quota.clone())
                .clone();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Isolation, Tenant};
    use std::{
        future::{pending, ready},
        pin::pin,
        task::Poll,
    };

    const SHORT: Duration = Duration::from_millis(2);
    const LONG: Duration = Duration::from_secs(60);
    fn size(n: usize) -> Reserve {
        Reserve {
            connections: n,
            requests: n,
            dns: n,
            handshakes: n,
            buffered_bytes: n,
            yara: n,
            clam: n,
            waiters: n,
        }
    }
    fn snapshot(names: &[(&str, usize)], limit: usize) -> Snapshot {
        Snapshot::fixture(
            names
                .iter()
                .map(|(name, n)| Tenant::fixture(name, Quota::new(size(*n))))
                .collect(),
            Limits {
                connections: limit + 1,
                unauthenticated: 1,
                requests: limit,
                dns: limit,
                handshakes: limit,
                buffered_bytes: limit,
                yara: limit,
                clam: limit,
                waiters: limit,
                ..Limits::default()
            },
            Isolation::Required,
        )
    }

    #[tokio::test]
    async fn bounded_wait_and_recovery() {
        let (own, all) = (Pool::new(1, 1), Pool::new(1, 1));
        let slot = own.enter(&all, SHORT).await.unwrap();
        assert_eq!(own.enter(&all, SHORT).await.unwrap_err(), Failure(503));
        assert_eq!(own.expired.load(Relaxed), 1);
        assert_eq!((own.waiting.used(), all.waiting.used()), (0, 0));
        drop(slot);
        assert!(own.enter(&all, SHORT).await.is_ok());
    }

    fn queue(door: &Door) -> Ticket {
        let ticket = door.arrive().unwrap();
        assert!(matches!(ticket, Ticket::Queued(..)));
        ticket
    }
    #[tokio::test]
    async fn time_to_authenticate_starts_at_arrival_or_after_the_queue() {
        let door = Door::new(1, 1, LONG);
        let ticket = door.arrive().unwrap_or_else(|_| panic!("free permit"));
        let arrived = ticket.arrived();
        let (held, started) = door.admit(ticket, pending()).await.unwrap();
        assert_eq!(started, arrived);
        let ticket = door.arrive().unwrap_or_else(|_| panic!("free place"));
        let released = Instant::now();
        drop(held);
        let (_permit, started) = door.admit(ticket, pending()).await.unwrap();
        assert!(started >= released);
    }

    #[tokio::test]
    async fn door_bounds_its_queue_and_cleans_up_every_exit() {
        let door = Door::new(1, 2, SHORT);
        let Ok(Ticket::Admitted(held, _)) = door.arrive() else {
            panic!("a free permit must admit at once")
        };
        let (late, left) = (queue(&door), queue(&door));
        assert!(door.arrive().is_err());
        assert_eq!(door.waiting.used(), 2);
        assert_eq!(door.admit(late, pending()).await.unwrap_err(), Failure(503));
        assert_eq!(door.admit(left, ready(())).await.unwrap_err(), Failure(0));
        // An aborted session task drops its wait in the same way.
        let aborted = queue(&door);
        {
            let mut wait = pin!(door.admit(aborted, pending()));
            std::future::poll_fn(|cx| {
                assert!(wait.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        assert_eq!((door.active.used(), door.waiting.used()), (1, 0));
        let row = door.json();
        for (key, n) in [
            ("refused", 1),
            ("queued", 3),
            ("expired", 1),
            ("abandoned", 1),
        ] {
            assert_eq!(row[key], n, "{key}");
        }
        drop(held);
        assert!(matches!(door.arrive(), Ok(Ticket::Admitted(..))));
    }

    #[tokio::test]
    async fn door_admits_in_order_and_closes_for_waiters_only() {
        let door = Door::new(1, 2, LONG);
        let held = door.arrive().unwrap();
        let (a, b) = (queue(&door), queue(&door));
        let (mut a, mut b) = (
            pin!(door.admit(a, pending())),
            pin!(door.admit(b, pending())),
        );
        std::future::poll_fn(|cx| {
            assert!(a.as_mut().poll(cx).is_pending());
            assert!(b.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(held);
        // The permit belongs to the head of the queue, not to the next arrival.
        assert!(door.arrive().is_err());
        std::future::poll_fn(|cx| {
            assert!(b.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let first = a.await.unwrap();
        door.close();
        assert_eq!(b.await.unwrap_err(), Failure(0));
        assert_eq!((door.active.used(), door.waiting.used()), (1, 0));
        drop(first);
        assert_eq!(door.active.used(), 0);
    }

    /// Polls once, as a runtime would, then stalls past the deadline.
    async fn stall(wait: std::pin::Pin<&mut impl Future>) {
        let mut wait = wait;
        std::future::poll_fn(|cx| {
            assert!(wait.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        std::thread::sleep(SHORT * 5);
    }
    #[tokio::test]
    async fn a_permit_freed_after_the_deadline_is_not_used() {
        let (own, all) = (Pool::new(1, 1), Pool::new(1, 1));
        let held = own.enter(&all, SHORT).await.unwrap();
        let mut wait = pin!(own.enter(&all, SHORT));
        stall(wait.as_mut()).await;
        drop(held);
        assert_eq!(wait.await.unwrap_err(), Failure(503));
        assert_eq!(own.expired.load(Relaxed), 1);
        assert_eq!((own.active.used(), all.active.used()), (0, 0));

        let door = Door::new(1, 1, SHORT);
        let held = door.arrive().unwrap();
        let mut wait = pin!(door.admit(queue(&door), pending()));
        stall(wait.as_mut()).await;
        drop(held);
        assert_eq!(wait.await.unwrap_err(), Failure(503));
        assert_eq!(door.expired.load(Relaxed), 1);
        assert_eq!((door.active.used(), door.waiting.used()), (0, 0));
    }

    #[test]
    fn refused_admission_rolls_back() {
        let (own, all) = (Gate::new(4), Gate::new(2));
        assert!(admit(&own, &all, 3).is_err());
        assert_eq!((own.used(), all.used()), (0, 0));
        let held = admit(&own, &all, 2).unwrap();
        assert!(admit(&own, &all, 1).is_err());
        assert_eq!((own.used(), all.used()), (2, 2));
        assert!(own.enter(usize::MAX).is_err());
        drop(held);
        assert_eq!((own.used(), all.used()), (0, 0));
    }

    #[tokio::test]
    async fn exhausted_scanner_ceiling_is_counted() {
        let global = Pool::new(1, 2);
        let (a, b) = (Pool::new(1, 1), Pool::new(1, 1));
        let held = a.enter(&global, SHORT).await.unwrap();
        assert_eq!(global.active.refused.load(Relaxed), 0);
        assert_eq!(b.enter(&global, SHORT).await.unwrap_err(), Failure(503));
        assert!(global.active.refused.load(Relaxed) > 0);
        assert_eq!(global.expired.load(Relaxed), 1);
        drop(held);
        assert_eq!((b.active.used(), global.active.used()), (0, 0));
        assert!(b.enter(&global, SHORT).await.is_ok());
    }

    // Fails within milliseconds if a tenant permit is released before its global one.
    #[test]
    fn rapid_reentry_never_takes_a_reserved_unit() {
        let global = Gate::new(2);
        let (noisy, quiet) = (Gate::new(1), Gate::new(1));
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    while !done.load(Relaxed) {
                        let _ = admit(&noisy, &global, 1);
                    }
                });
            }
            let refused = (0..200_000)
                .filter(|_| admit(&quiet, &global, 1).is_err())
                .count();
            done.store(true, Relaxed);
            assert_eq!(refused, 0);
        });
        assert_eq!(global.refused.load(Relaxed), 0);
    }

    // Held completions make the schedule deterministic. No clock is involved.
    #[tokio::test]
    async fn continuously_ready_tenants_dispatch_once_per_round() {
        let global = Pool::new(2, 2);
        let tenants = [Pool::new(1, 1), Pool::new(1, 1)];
        let mut running = [None, None];
        for i in 0..2 {
            running[i] = Some(tenants[i].enter(&global, LONG).await.unwrap());
        }
        for round in 0..100 {
            // Refresh the cooperative budget, which otherwise forces a spurious wait.
            tokio::task::yield_now().await;
            let (a, b) = (
                tenants[0].enter(&global, LONG),
                tenants[1].enter(&global, LONG),
            );
            let (mut a, mut b) = (pin!(a), pin!(b));
            // Both queue heads are ready. Neither can pass its own held slot.
            std::future::poll_fn(|cx| {
                assert!(a.as_mut().poll(cx).is_pending());
                assert!(b.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            for tenant in &tenants {
                assert_eq!(tenant.enter(&global, LONG).await.unwrap_err(), Failure(503));
            }
            // Alternate which tenant completes first. The other gains nothing.
            let first = round % 2;
            running[first] = None;
            std::future::poll_fn(|cx| {
                let (own, other) = if first == 0 {
                    (a.as_mut().poll(cx), b.as_mut().poll(cx))
                } else {
                    (b.as_mut().poll(cx), a.as_mut().poll(cx))
                };
                assert!(other.is_pending(), "borrowed a completed slot");
                let Poll::Ready(slot) = own else {
                    panic!("missed its reserved turn")
                };
                running[first] = Some(slot.unwrap());
                Poll::Ready(())
            })
            .await;
            running[1 - first] = None;
            running[1 - first] = Some(if first == 0 { b.await } else { a.await }.unwrap());
            assert_eq!(global.active.used(), 2);
        }
        drop(running);
        assert_eq!((global.active.used(), global.waiting.used()), (0, 0));
    }

    #[test]
    fn reservations_survive_generations_and_drain_before_reuse() {
        let mut ledger = Ledger::default();
        let mut one = snapshot(&[("a", 2), ("b", 2)], 4);
        ledger.bind(&mut one).unwrap();
        let held = admit(&one.tenants[0].quota.yara.active, &Gate::new(4), 1).unwrap();
        // Rotation keeps the same occupancy and cannot resize it.
        let mut two = snapshot(&[("a", 2), ("b", 2)], 4);
        ledger.bind(&mut two).unwrap();
        assert!(Arc::ptr_eq(&one.tenants[0].quota, &two.tenants[0].quota));
        assert_eq!(two.tenants[0].quota.yara.active.used(), 1);
        assert!(ledger.bind(&mut snapshot(&[("a", 1)], 4)).is_err());
        assert!(
            ledger
                .bind(&mut snapshot(&[("a", 2), ("b", 2), ("c", 1)], 4))
                .is_err()
        );
        // Removing a keeps its reservation while a detached lease remains.
        let mut three = snapshot(&[("b", 2)], 4);
        ledger.bind(&mut three).unwrap();
        drop((one, two));
        assert!(
            ledger
                .bind(&mut snapshot(&[("b", 2), ("c", 2)], 4))
                .is_err()
        );
        drop(held);
        let mut four = snapshot(&[("b", 2), ("c", 2)], 4);
        ledger.bind(&mut four).unwrap();
        assert!(Arc::ptr_eq(&three.tenants[0].quota, &four.tenants[0].quota));
        assert_eq!(ledger.0.len(), 2);
    }

    #[test]
    fn unauthenticated_budget_counts_against_connections() {
        let mut candidate = snapshot(&[("a", 4)], 4);
        candidate.limits.unauthenticated = 2;
        assert!(Ledger::default().bind(&mut candidate).is_err());
        candidate.limits.unauthenticated = 1;
        assert!(Ledger::default().bind(&mut candidate).is_ok());
        candidate.limits.auth_waiters = 1;
        assert!(Ledger::default().bind(&mut candidate).is_err());
        candidate.reserved = false;
        assert!(Ledger::default().bind(&mut candidate).is_ok());
    }
}
