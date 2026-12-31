use crate::{
    http::{Body, Failure, Result},
    metrics::{Counters, Metrics},
    policy::{Clam, Class, Limits, Route, Tenant, identifier},
};
use anyhow::ensure;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use yara_x::{Compiler, Scanner};

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Literal {
    id: String,
    pattern: String,
    severity: u8,
}
pub struct Rules {
    pub(crate) compiled: yara_x::Rules,
    severity: HashMap<String, u8>,
}

// Only generate bounded literal existence rules. No raw source, includes or modules.
pub fn compile(namespace: &str, specs: &[Literal]) -> anyhow::Result<Option<Rules>> {
    if specs.is_empty() {
        return Ok(None);
    }
    ensure!(
        identifier(namespace) && specs.len() <= 64,
        "invalid namespace or too many rules"
    );
    let mut compiler = Compiler::new();
    compiler
        .new_namespace(namespace)
        .enable_includes(false)
        .error_on_slow_pattern(true)
        .error_on_slow_loop(true);
    let mut severity = HashMap::new();
    for s in specs {
        let text = s.pattern.as_bytes();
        ensure!(
            identifier(&s.id)
                && (1..=10).contains(&s.severity)
                && (8..=256).contains(&text.len())
                && text
                    .iter()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
                && text.iter().collect::<std::collections::HashSet<_>>().len() >= 4,
            "invalid rule metadata or weak literal"
        );
        let id = format!("r_{}", s.id);
        ensure!(
            severity.insert(id.clone(), s.severity).is_none(),
            "duplicate rule"
        );
        let rule = format!(
            r#"rule {id} {{ meta: severity = {} strings: $marker = "{}" condition: $marker }}"#,
            s.severity, s.pattern
        );
        compiler
            .add_source(rule.as_str())
            .map_err(|_| anyhow::anyhow!("rule compilation failed"))?;
    }
    ensure!(compiler.warnings().is_empty(), "rule compiler warnings");
    let compiled = compiler.build();
    {
        let start = Instant::now();
        let mut scanner = Scanner::new(&compiled);
        scanner
            .set_timeout(Duration::from_secs(1))
            .fast_scan(false)
            .max_matches_per_pattern(1);
        for s in specs {
            let results = scanner.scan(s.pattern.as_bytes())?;
            let id = format!("r_{}", s.id);
            ensure!(
                results.matching_rules().any(|r| r.identifier() == id),
                "rule self-test failed"
            );
        }
        for benign in [
            b"ordinary synthetic document".as_slice(),
            &vec![b'a'; 1 << 20],
        ] {
            ensure!(
                scanner.scan(benign)?.matching_rules().next().is_none(),
                "rule matched benign fixture"
            );
        }
        ensure!(
            start.elapsed() < Duration::from_secs(3),
            "rule self-test exceeded budget"
        );
    }
    Ok(Some(Rules { compiled, severity }))
}

type Key = [u8; 32];
#[derive(Default)]
struct Entries {
    map: HashMap<Key, Instant>,
    fifo: VecDeque<Key>,
}
// Owned by one tenant route in one immutable snapshot. Never used for AV.
pub struct Verdicts {
    max_bytes: usize,
    capacity: usize,
    entries: Mutex<Entries>,
}
impl Verdicts {
    pub fn new(capacity: usize, max_bytes: usize) -> Self {
        Self {
            max_bytes,
            capacity,
            entries: Mutex::default(),
        }
    }
    fn contains(&self, key: &Key, now: Instant) -> bool {
        self.entries
            .lock()
            .unwrap()
            .map
            .get(key)
            .is_some_and(|t| *t > now)
    }
    fn insert(&self, key: Key, now: Instant, counts: &Counters) {
        let mut c = self.entries.lock().unwrap();
        if let Some(t) = c.map.get_mut(&key) {
            *t = now + Duration::from_secs(60);
            return;
        }
        if c.map.len() >= self.capacity {
            if let Some(old) = c.fifo.pop_front() {
                c.map.remove(&old);
            }
            counts.evicted.fetch_add(1, Relaxed);
        }
        c.map.insert(key, now + Duration::from_secs(60));
        c.fifo.push_back(key);
    }
}

struct Pool {
    active: Arc<Semaphore>,
    waiting: Semaphore,
    size: (usize, usize),
    budget: Duration,
}
impl Pool {
    fn new(n: usize, l: &Limits) -> Self {
        Self {
            active: Arc::new(Semaphore::new(n)),
            waiting: Semaphore::new(l.waiters),
            size: (n, l.waiters),
            budget: Duration::from_millis(l.queue_ms),
        }
    }
    /// Occupied includes abandoned leases whose supervisor has not confirmed reaping.
    fn gauges(&self) -> (usize, usize) {
        (
            self.size.0 - self.active.available_permits(),
            self.size.1 - self.waiting.available_permits(),
        )
    }
    async fn enter(&self) -> Result<OwnedSemaphorePermit> {
        if let Ok(p) = self.active.clone().try_acquire_owned() {
            return Ok(p);
        }
        let _queue = self.waiting.try_acquire().map_err(|_| Failure(503))?;
        timeout(self.budget, self.active.clone().acquire_owned())
            .await
            .map_err(|_| Failure(503))?
            .map_err(|_| Failure(503))
    }
}
pub struct Pipeline {
    yara: Pool,
    clam: Pool,
    bytes: Arc<Semaphore>,
    deadline: Duration,
    max: usize,
}
struct Held {
    data: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}
pub struct Context<'a> {
    pub tenant: &'a Tenant,
    pub route: &'a Route,
    pub metrics: &'a Metrics,
    pub path: &'a str,
    pub method: &'a str,
    pub retired: &'a tokio::sync::watch::Sender<bool>,
    pub version: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Png,
    Pdf,
    Executable,
    Archive,
    Unknown,
}
fn classify(prefix: &[u8]) -> Kind {
    if prefix.starts_with(b"\x89PNG\r\n\x1a\n") {
        Kind::Png
    } else if prefix.starts_with(b"%PDF-") {
        Kind::Pdf
    } else if prefix.starts_with(b"MZ") || prefix.starts_with(b"\x7fELF") {
        Kind::Executable
    } else if [
        b"PK".as_slice(),
        b"\x1f\x8b",
        b"Rar!",
        b"7z\xbc\xaf\x27\x1c",
        b"BZh",
        b"\xfd7zXZ\0",
        b"\x28\xb5\x2f\xfd",
    ]
    .iter()
    .any(|p| prefix.starts_with(p))
        || prefix.get(257..262) == Some(b"ustar")
    {
        Kind::Archive
    } else {
        Kind::Unknown
    }
}
fn allowed(ctx: &Context<'_>, body: &Body<'_>, prefix: &[u8]) -> bool {
    let kind = classify(prefix);
    if body.media.is_some_and(|m| {
        let media = m
            .split(|b| *b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        media
            .get(..10)
            .is_some_and(|v| v.eq_ignore_ascii_case(b"multipart/"))
            || [
                "application/zip",
                "application/gzip",
                "application/x-tar",
                "application/x-7z-compressed",
                "application/x-rar-compressed",
            ]
            .iter()
            .any(|v| media.eq_ignore_ascii_case(v.as_bytes()))
    }) {
        return false;
    }
    match ctx.route.class {
        Class::A => true,
        Class::B => {
            kind == Kind::Png
                && matches!(ctx.method, "GET" | "HEAD")
                && body
                    .media
                    .is_some_and(|s| s.eq_ignore_ascii_case(b"image/png"))
                && ctx
                    .path
                    .split('?')
                    .next()
                    .is_some_and(|s| s.ends_with(".png"))
        }
        Class::C | Class::D => {
            kind != Kind::Archive && (kind != Kind::Unknown || ctx.route.scan_unknown)
        }
        Class::E => false,
    }
}

impl Context<'_> {
    async fn supervised(
        &self,
        workers: &crate::worker::Workers,
        av: bool,
        data: &[u8],
        deadline: Duration,
        permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        let mut retired = self.retired.subscribe();
        tokio::select! {
            biased;
            _=retired.wait_for(|v| *v)=>Err(Failure(403)),
            result=workers.scan(av,data,deadline,permit)=>result,
        }
    }
}
impl Pipeline {
    pub fn new(l: &Limits) -> Self {
        Self {
            yara: Pool::new(l.yara, l),
            clam: Pool::new(l.clam, l),
            bytes: Arc::new(Semaphore::new(l.buffered_bytes)),
            deadline: Duration::from_millis(l.scan_ms),
            max: l.body_bytes,
        }
    }
    pub fn available_bytes(&self) -> usize {
        self.bytes.available_permits()
    }
    /// Occupied and waiting counts for YARA, then ClamAV.
    pub fn gauges(&self) -> [(usize, usize); 2] {
        [self.yara.gauges(), self.clam.gauges()]
    }
    async fn yara(&self, ctx: &Context<'_>, held: Held) -> Result<Held> {
        let rules = ctx.tenant.rules.clone().ok_or(Failure(503))?;
        let counts = ctx.metrics.counts.clone();
        let queued = Instant::now();
        let permit = self.yara.enter().await?;
        let deadline = self.deadline;
        if let Some(workers) = ctx.tenant.workers.as_ref().filter(|w| w.has(false)) {
            let start = Instant::now();
            counts.yara_queue.observe(start - queued);
            let _service = counts.yara_service.timer();
            let verdict = ctx
                .supervised(workers, false, &held.data, deadline, permit)
                .await;
            counts
                .yara
                .record(held.data.len(), start - queued, start.elapsed());
            if verdict == Err(Failure(403)) {
                ctx.metrics.event(format!(
                    "block engine=yara tenant={} version={}",
                    ctx.tenant.name, ctx.version
                ));
            }
            verdict?;
            return Ok(held);
        }
        if !cfg!(feature = "loopback-lab") {
            return Err(Failure(503));
        }
        let worker = tokio::task::spawn_blocking(move || {
            // Ownership follows the blocking worker even if the network future is cancelled.
            let _permit = permit;
            let start = Instant::now();
            counts.yara_queue.observe(start - queued);
            let _service = counts.yara_service.timer();
            let mut scanner = Scanner::new(&rules.compiled);
            scanner
                .set_timeout(deadline)
                .fast_scan(false)
                .max_matches_per_pattern(1);
            let res = scanner.scan(&held.data).map_err(|e| match e {
                yara_x::ScanError::Timeout => Failure(504),
                _ => Failure(503),
            })?;
            counts
                .yara
                .record(held.data.len(), start - queued, start.elapsed());
            let hit = res
                .matching_rules()
                .next()
                .map(|r| (r.identifier().to_owned(), rules.severity[r.identifier()]));
            Ok::<_, Failure>((held, hit))
        });
        let (held, hit) = timeout(deadline, worker)
            .await
            .map_err(|_| Failure(504))?
            .map_err(|_| Failure(503))??;
        if let Some((id, severity)) = hit {
            ctx.metrics.event(format!(
                "block engine=yara tenant={} rule={} severity={} version={}",
                ctx.tenant.name, id, severity, ctx.version
            ));
            return Err(Failure(403));
        }
        Ok(held)
    }
    async fn inspect(&self, ctx: &Context<'_>, mut held: Held) -> Result<Held> {
        let counts = &ctx.metrics.counts;
        // Hash large objects off the I/O runtime. Context is encoded by cache ownership.
        let mut pending = None;
        if let Some(cache) = &ctx.route.cache
            && held.data.len() <= cache.max_bytes
        {
            let job = tokio::task::spawn_blocking(move || {
                let key: Key = Sha256::digest(&held.data).into();
                (held, key)
            });
            let key;
            (held, key) = job.await.map_err(|_| Failure(503))?;
            if *ctx.retired.borrow() {
                return Err(Failure(403));
            }
            if cache.contains(&key, Instant::now()) {
                counts.hits.fetch_add(1, Relaxed);
                return Ok(held);
            }
            counts.misses.fetch_add(1, Relaxed);
            pending = Some((cache, key));
        }
        if ctx.route.class == Class::C || ctx.tenant.rules.is_some() {
            held = self.yara(ctx, held).await.inspect_err(|e| {
                if e.0 == 504 {
                    counts.scan_timeout.fetch_add(1, Relaxed);
                }
                if e.0 != 403 {
                    counts.yara_failed.fetch_add(1, Relaxed);
                }
            })?;
        }
        if ctx.route.class == Class::D {
            let queued = Instant::now();
            let permit = self.clam.enter().await.inspect_err(|_| {
                counts.clam_failed.fetch_add(1, Relaxed);
            })?;
            let start = Instant::now();
            counts.clam_queue.observe(start - queued);
            let verdict = if let Some(workers) = ctx.tenant.workers.as_ref().filter(|w| w.has(true))
            {
                ctx.supervised(workers, true, &held.data, self.deadline, permit)
                    .await
            } else if let Some(clam) = &ctx.tenant.shared_clam {
                // Preview only. Releasing this permit says nothing about daemon work.
                let _permit = permit;
                timeout(self.deadline, clamd(clam, &held.data, None))
                    .await
                    .unwrap_or(Err(Failure(504)))
            } else {
                Err(Failure(503))
            };
            counts.clam_service.observe(start.elapsed());
            if let Err(Failure(code)) = verdict
                && code != 403
            {
                counts.clam_failed.fetch_add(1, Relaxed);
                if code == 504 {
                    counts.scan_timeout.fetch_add(1, Relaxed);
                }
            }
            counts
                .clam
                .record(held.data.len(), start - queued, start.elapsed());
            if verdict == Err(Failure(403)) {
                ctx.metrics
                    .event(format!("block engine=clam tenant={}", ctx.tenant.name));
            }
            verdict?;
        }
        if *ctx.retired.borrow() {
            return Err(Failure(403));
        }
        if let Some((cache, key)) = pending {
            cache.insert(key, Instant::now(), counts);
        }
        Ok(held)
    }

    pub async fn transfer<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
        &self,
        ctx: &Context<'_>,
        body: &Body<'_>,
        header: &[u8],
        from: &mut R,
        to: &mut W,
    ) -> Result<()> {
        let len = body.length;
        if len > self.max {
            return Err(Failure(413));
        }
        if ctx.route.class == Class::E || (ctx.route.class != Class::A && body.unsupported) {
            return Err(Failure(403));
        }
        let mut prefix = [0u8; 512];
        let mut prefix_len = 0;
        let mut held = None;
        if len > 0 && ctx.route.class != Class::A {
            if ctx.route.class == Class::B {
                prefix_len = len.min(prefix.len());
                from.read_exact(&mut prefix[..prefix_len]).await?;
                if !allowed(ctx, body, &prefix[..prefix_len]) {
                    return Err(Failure(403));
                }
            } else {
                let permit = self
                    .bytes
                    .clone()
                    .try_acquire_many_owned(len as u32)
                    .map_err(|_| Failure(503))?;
                let mut h = Held {
                    data: vec![0; len],
                    _permit: permit,
                };
                from.read_exact(&mut h.data).await?;
                if !allowed(ctx, body, &h.data[..len.min(512)]) {
                    return Err(Failure(403));
                }
                held = Some(self.inspect(ctx, h).await?);
            }
        }
        // The verdict may have raced with a change of credentials or rules.
        if *ctx.retired.borrow() {
            return Err(Failure(403));
        }
        // After writing starts only close on failure. Never append a second response.
        let abort = |_| Failure(0);
        to.write_all(header).await.map_err(abort)?;
        if let Some(h) = held {
            to.write_all(&h.data).await.map_err(abort)?;
        } else if len > 0 {
            to.write_all(&prefix[..prefix_len]).await.map_err(abort)?;
            let left = (len - prefix_len) as u64;
            if tokio::io::copy_buf(&mut from.take(left), to)
                .await
                .map_err(abort)?
                != left
            {
                return Err(Failure(0));
            }
        }
        to.flush().await.map_err(abort)?;
        Ok(())
    }
}

async fn reply(s: UnixStream) -> Result<Vec<u8>> {
    // Each non-IDSESSION command has a single reply followed by EOF.
    // A clean prefix followed by more bytes is a protocol error.
    let mut buf = Vec::with_capacity(128);
    s.take(1025)
        .read_to_end(&mut buf)
        .await
        .map_err(|_| Failure(503))?;
    if buf.len() > 1024 || buf.pop() != Some(0) || buf.contains(&0) {
        return Err(Failure(503));
    }
    Ok(buf)
}
async fn command(c: &Clam, pid: Option<u32>, cmd: &[u8]) -> Result<UnixStream> {
    let mut s = UnixStream::connect(&c.socket)
        .await
        .map_err(|_| Failure(503))?;
    if let Some(pid) = pid
        && s.peer_cred().map_err(|_| Failure(503))?.pid() != Some(pid as i32)
    {
        return Err(Failure(503));
    }
    s.write_all(cmd).await.map_err(|_| Failure(503))?;
    Ok(s)
}
pub(crate) async fn probe(c: &Clam, pid: Option<u32>) -> Result<()> {
    let (ping, version) = tokio::try_join!(
        async { reply(command(c, pid, b"zPING\0").await?).await },
        async { reply(command(c, pid, b"zVERSION\0").await?).await },
    )?;
    if ping != b"PONG" || version != c.version.as_bytes() {
        return Err(Failure(503));
    }
    Ok(())
}
pub(crate) async fn clamd(c: &Clam, data: &[u8], pid: Option<u32>) -> Result<()> {
    probe(c, pid).await?;
    let mut s = command(c, pid, b"zINSTREAM\0").await?;
    for chunk in data.chunks(65536) {
        s.write_u32(chunk.len() as u32)
            .await
            .map_err(|_| Failure(503))?;
        s.write_all(chunk).await.map_err(|_| Failure(503))?;
    }
    s.write_u32(0).await.map_err(|_| Failure(503))?;
    let answer = reply(s).await?;
    if answer == b"stream: OK" {
        if reply(command(c, pid, b"zVERSION\0").await?).await? != c.version.as_bytes() {
            return Err(Failure(503));
        }
        Ok(())
    } else if answer.starts_with(b"stream: ") && answer.ends_with(b" FOUND") {
        Err(Failure(403))
    } else {
        Err(Failure(503))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unsafe_rules() {
        for pat in ["abc", "aaaaaaaaa", "abcde\"test", "abcde\\test", "ordinary"] {
            assert!(
                compile(
                    "tenant",
                    &[Literal {
                        id: "test".into(),
                        pattern: pat.into(),
                        severity: 3
                    }]
                )
                .is_err()
            );
        }
    }
    #[test]
    fn cache_bound_expiry_and_isolation() {
        let a = Verdicts::new(1, 1024);
        let b = Verdicts::new(1, 1024);
        let counts = Counters::default();
        let now = Instant::now();
        a.insert([1; 32], now, &counts);
        assert!(a.contains(&[1; 32], now));
        assert!(!b.contains(&[1; 32], now));
        assert!(!a.contains(&[1; 32], now + Duration::from_secs(60)));
        a.insert([2; 32], now, &counts);
        assert!(!a.contains(&[1; 32], now));
        assert_eq!(counts.evicted.load(Relaxed), 1);
    }
    #[tokio::test]
    async fn bounded_wait_and_recovery() {
        let p = Pool::new(
            1,
            &Limits {
                waiters: 1,
                queue_ms: 2,
                ..Limits::default()
            },
        );
        let slot = p.enter().await.unwrap();
        assert_eq!(p.enter().await.unwrap_err(), Failure(503));
        drop(slot);
        assert!(p.enter().await.is_ok());
    }
}
