use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{self, SyncSender},
    },
    time::Duration,
};

#[derive(Default, Debug, serde::Serialize)]
pub struct Counters {
    pub accepted: AtomicU64,
    pub completed: AtomicU64,
    pub denied: AtomicU64,
    pub shed: AtomicU64,
    pub expired: AtomicU64,
    pub lost: AtomicU64,
    pub yara: Stage,
    pub clam: Stage,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub evicted: AtomicU64,
    pub tls_bypass: AtomicU64,
    pub reload_failed: AtomicU64,
    pub yara_failed: AtomicU64,
    pub clam_failed: AtomicU64,
    pub scan_timeout: AtomicU64,
    pub policy: Histogram,
    pub exchange: Histogram,
    pub tls_upstream: Histogram,
    pub tls_downstream: Histogram,
    pub yara_queue: Histogram,
    pub yara_service: Histogram,
    pub clam_queue: Histogram,
    pub clam_service: Histogram,
}
#[derive(Default, Debug, serde::Serialize)]
pub struct Stage {
    pub count: AtomicU64,
    pub bytes: AtomicU64,
    pub queue_ns: AtomicU64,
    pub service_ns: AtomicU64,
}
impl Stage {
    pub fn record(&self, n: usize, queue: Duration, service: Duration) {
        self.count.fetch_add(1, Relaxed);
        self.bytes.fetch_add(n as u64, Relaxed);
        self.queue_ns.fetch_add(queue.as_nanos() as u64, Relaxed);
        self.service_ns
            .fetch_add(service.as_nanos() as u64, Relaxed);
    }
}
enum Event {
    Line(String),
    Drain(tokio::sync::oneshot::Sender<()>),
}
pub struct Metrics {
    pub counts: Arc<Counters>,
    tx: SyncSender<Event>,
}
impl Metrics {
    pub fn start() -> Self {
        let (tx, rx) = mpsc::sync_channel(1024);
        std::thread::spawn(move || {
            for event in rx {
                match event {
                    Event::Line(line) => {
                        use std::io::Write;
                        let _ = writeln!(std::io::stderr().lock(), "{line}");
                    }
                    Event::Drain(done) => {
                        let _ = done.send(());
                    }
                }
            }
        });
        Self {
            counts: Arc::default(),
            tx,
        }
    }
    pub async fn drain(&self) {
        let (done, flushed) = tokio::sync::oneshot::channel();
        if self.tx.try_send(Event::Drain(done)).is_ok() {
            let _ = tokio::time::timeout(Duration::from_millis(200), flushed).await;
        }
    }
    pub fn event(&self, line: String) {
        if self.tx.try_send(Event::Line(line)).is_err() {
            self.counts.lost.fetch_add(1, Relaxed);
        }
    }
}

// Non-cumulative bucket counts. Convert to cumulative counts only on export.
pub const BOUNDS_US: [u64; 15] = [
    1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 50000, 250000, 1000000,
];

#[derive(Default, Debug, serde::Serialize)]
pub struct Histogram {
    bins: [AtomicU64; BOUNDS_US.len() + 1],
    ns: AtomicU64,
}

impl Histogram {
    pub fn observe(&self, elapsed: Duration) {
        let ns = elapsed.as_nanos() as u64;
        let idx = BOUNDS_US.partition_point(|limit| limit * 1000 < ns);
        self.ns.fetch_add(ns, Relaxed);
        self.bins[idx].fetch_add(1, Relaxed);
    }

    pub fn timer(&self) -> Timer<'_> {
        Timer(self, std::time::Instant::now())
    }
}

#[must_use]
pub struct Timer<'a>(&'a Histogram, std::time::Instant);

impl Drop for Timer<'_> {
    fn drop(&mut self) {
        self.0.observe(self.1.elapsed());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn histogram_boundaries() {
        let h = Histogram::default();
        for nanos in [0, 1000, 1001, 1_000_000_001] {
            h.observe(Duration::from_nanos(nanos));
        }
        assert_eq!(h.bins[0].load(Relaxed), 2);
        assert_eq!(h.bins[1].load(Relaxed), 1);
        assert_eq!(h.bins[BOUNDS_US.len()].load(Relaxed), 1);
    }
}
