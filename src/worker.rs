//! One supervisor per tenant, generation and engine. No proxy secrets in the slot.
use crate::{
    http::{Failure, Result},
    policy::{Clam, identifier},
    scan::{self, Literal},
};
use anyhow::{Context, ensure};
use rustix::time::{ClockId, clock_gettime};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    os::{
        fd::OwnedFd,
        unix::{fs::PermissionsExt, net::UnixStream as Pair, process::CommandExt},
    },
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::OwnedSemaphorePermit,
    time::{sleep, timeout},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoints {
    generation: String,
    uid: u32,
    clam_uid: Option<u32>,
    yara: Option<String>,
    clam: Option<String>,
}
pub struct Workers {
    endpoints: Endpoints,
    yara: [u8; 32],
    clam: [u8; 32],
}
fn binding(name: &str, generation: &str, rules: &[Literal], clam: Option<&Clam>) -> [u8; 32] {
    let material = serde_json::to_vec(&(name, generation, rules, clam.map(|c| &c.version)))
        .expect("literal serialization");
    Sha256::digest(material).into()
}
/// Slot occupancy as the proxy sees it. The supervisor closes the connection only
/// after an idle engine or a reaped child, so an abandoned lease keeps its permit
/// until that close. A stuck supervisor therefore stays quarantined.
struct Lease {
    stream: Option<UnixStream>,
    permit: Option<OwnedSemaphorePermit>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let (Some(mut stream), Some(permit)) = (self.stream.take(), self.permit.take()) else {
            return;
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _permit = permit;
                let _ = stream.shutdown().await;
                let mut late = [0; 64];
                while matches!(stream.read(&mut late).await, Ok(n) if n > 0) {}
            });
        }
    }
}
fn now() -> u64 {
    let t = clock_gettime(ClockId::Monotonic);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}
impl Workers {
    pub fn new(
        e: Endpoints,
        name: &str,
        rules: &[Literal],
        clam: Option<&Clam>,
        preview: bool,
    ) -> anyhow::Result<Self> {
        ensure!(
            identifier(&e.generation)
                && (cfg!(feature = "loopback-lab")
                    || [e.uid, e.clam_uid.unwrap_or(e.uid)]
                        .iter()
                        .all(|uid| *uid != 0 && *uid != rustix::process::geteuid().as_raw())),
            "invalid scanner generation or uid"
        );
        ensure!(
            e.yara.is_some() != rules.is_empty()
                && (e.clam.is_some() == clam.is_some() || (preview && e.clam.is_none()))
                && (e.yara.is_some() || e.clam.is_some())
                && e.yara != e.clam
                && e.yara
                    .iter()
                    .chain(e.clam.iter())
                    .all(|p| p.starts_with('/')),
            "missing or conflicting worker endpoints"
        );
        Ok(Self {
            yara: binding(name, &e.generation, rules, None),
            clam: binding(name, &e.generation, &[], clam),
            endpoints: e,
        })
    }
    pub fn has(&self, av: bool) -> bool {
        let e = &self.endpoints;
        if av { &e.clam } else { &e.yara }.is_some()
    }
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        let e = &self.endpoints;
        e.yara.iter().chain(&e.clam).map(String::as_str)
    }
    pub async fn scan(
        &self,
        av: bool,
        data: &[u8],
        limit: Duration,
        permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let (path, key) = if av {
            (&self.endpoints.clam, self.clam)
        } else {
            (&self.endpoints.yara, self.yara)
        };
        let path = path.as_ref().ok_or(Failure(503))?;
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let end = now() + limit.as_nanos() as u64;
        let mut lease = Lease {
            stream: None,
            permit: Some(permit),
        };
        let exchange = async {
            let stream = UnixStream::connect(path).await?;
            let uid = self.endpoints.uid;
            ensure!(
                stream.peer_cred()?.uid()
                    == if av {
                        self.endpoints.clam_uid.unwrap_or(uid)
                    } else {
                        uid
                    }
            );
            let stream = lease.stream.insert(stream);
            stream.write_all(&key).await?;
            stream.write_u64(id).await?;
            stream.write_u64(end).await?;
            stream.write_u32(data.len() as u32).await?;
            // Do not disclose content to an endpoint with a different binding.
            let mut ack = [0; 32];
            stream.read_exact(&mut ack).await?;
            ensure!(ack == key);
            stream.write_all(data).await?;
            let mut response = Vec::new();
            stream.take(11).read_to_end(&mut response).await?;
            if response.len() < 11 {
                // Supervisor closed its end. Nothing is left to drain.
                lease.stream = None;
            }
            ensure!(response.len() == 10 && response[..8] == id.to_be_bytes());
            Ok::<_, anyhow::Error>(u16::from_be_bytes([response[8], response[9]]))
        };
        let outcome = timeout(limit, exchange).await;
        if now() >= end {
            return Err(Failure(504));
        }
        match outcome {
            Ok(Ok(200)) => Ok(()),
            Ok(Ok(403)) => Err(Failure(403)),
            Err(_) | Ok(Ok(504)) => Err(Failure(504)),
            _ => Err(Failure(503)),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    socket: String,
    proxy_uid: u32,
    tenant: String,
    generation: String,
    scan_ms: u64,
    body_bytes: usize,
    #[serde(default)]
    rule: Vec<Literal>,
    clam: Option<Clam>,
    clamd_config: Option<String>,
}
fn child_command(mode: &str) -> Command {
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg(mode).arg(std::process::id().to_string());
    if !cfg!(feature = "loopback-lab") {
        cmd.env_clear().env("TMPDIR", "/tmp");
    }
    cmd
}

// Install the kernel backstop before consuming rules or executing clamd.
// Recheck the expected parent to close the fork-to-prctl race.
pub fn child(mode: &str, mut args: impl Iterator<Item = String>) -> anyhow::Result<()> {
    use rustix::process::{Signal, getppid, set_parent_process_death_signal};
    let parent = args.next().context("no supervisor")?.parse::<i32>()?;
    set_parent_process_death_signal(Some(Signal::KILL))?;
    ensure!(getppid().is_some_and(|pid| pid.as_raw_pid() == parent));
    if mode == "--yara-worker" {
        return yara_worker();
    }
    let executable = if cfg!(feature = "loopback-lab") {
        "clamd"
    } else {
        "/usr/sbin/clamd"
    };
    Err(Command::new(executable)
        .arg("--foreground")
        .arg("-c")
        .arg(args.next().context("missing clamd config")?)
        .exec()
        .into())
}
struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        // Never return an uncertain slot to service.
        if self.0.wait().is_err() {
            std::process::exit(1)
        }
        eprintln!("slot reaped pid={}", self.0.id());
    }
}
struct Engine {
    child: Owned,
    channel: Option<UnixStream>,
}
impl Engine {
    async fn start(c: &Config) -> anyhow::Result<Self> {
        if let (Some(av), Some(path)) = (&c.clam, &c.clamd_config) {
            let mut child = Owned(
                child_command("--av-worker")
                    .arg(path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );
            loop {
                ensure!(child.0.try_wait()?.is_none(), "clamd exited");
                if scan::probe(av, Some(child.0.id())).await.is_ok() {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
            Ok(Self {
                child,
                channel: None,
            })
        } else {
            let (parent, child) = Pair::pair()?;
            parent.set_nonblocking(true)?;
            let mut channel = UnixStream::from_std(parent)?;
            let child = Owned(
                child_command("--yara-worker")
                    .stdin(OwnedFd::from(child.try_clone()?))
                    .stdout(OwnedFd::from(child))
                    .stderr(Stdio::null())
                    .spawn()?,
            );
            let init = serde_json::to_vec(&(&c.tenant, &c.rule))?;
            channel.write_u32(init.len() as u32).await?;
            channel.write_all(&init).await?;
            ensure!(channel.read_u8().await? == 1);
            Ok(Self {
                child,
                channel: Some(channel),
            })
        }
    }
    async fn run(&mut self, c: &Config, id: u64, data: &[u8]) -> Result<()> {
        if let Some(av) = &c.clam {
            return scan::clamd(av, data, Some(self.child.0.id())).await;
        }
        let stream = self.channel.as_mut().ok_or(Failure(503))?;
        stream.write_u64(id).await?;
        stream.write_u32(data.len() as u32).await?;
        stream.write_all(data).await?;
        if stream.read_u64().await? != id {
            return Err(Failure(503));
        }
        match stream.read_u16().await? {
            200 => Ok(()),
            403 => Err(Failure(403)),
            _ => Err(Failure(503)),
        }
    }
}

// Run only the literal rules supplied at startup. No config path or bearer digest.
fn yara_worker() -> anyhow::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut word = [0; 4];
    input.read_exact(&mut word)?;
    let n = u32::from_be_bytes(word) as usize;
    ensure!(n <= 1 << 20);
    let mut init = vec![0; n];
    input.read_exact(&mut init)?;
    let (tenant, rules): (String, Vec<Literal>) = serde_json::from_slice(&init)?;
    let rules = scan::compile(&tenant, &rules)?.context("no rules")?;
    output.write_all(&[1])?;
    output.flush()?;
    let mut id = [0; 8];
    while input.read_exact(&mut id).is_ok() {
        input.read_exact(&mut word)?;
        let size = u32::from_be_bytes(word) as usize;
        ensure!((1..=64 << 20).contains(&size));
        let mut body = vec![0; size];
        input.read_exact(&mut body)?;
        let mut scanner = yara_x::Scanner::new(&rules.compiled);
        scanner.fast_scan(false).max_matches_per_pattern(1);
        let result = scanner.scan(&body)?;
        let status: u16 = if result.matching_rules().next().is_some() {
            403
        } else {
            200
        };
        output.write_all(&id)?;
        output.write_all(&status.to_be_bytes())?;
        output.flush()?;
    }
    Ok(())
}

async fn job(
    c: &Config,
    key: [u8; 32],
    engine: &mut Engine,
    s: &mut UnixStream,
    dispatched: &mut bool,
) -> anyhow::Result<()> {
    let mut header = [0; 52];
    timeout(Duration::from_secs(1), s.read_exact(&mut header)).await??;
    ensure!(header[..32] == key);
    let mut fields = &header[32..];
    let id = fields.read_u64().await?;
    let deadline = fields.read_u64().await?;
    let n = fields.read_u32().await? as usize;
    let end = deadline.min(now() + c.scan_ms * 1_000_000);
    ensure!((1..=c.body_bytes).contains(&n) && end > now());
    let work = async {
        s.write_all(&key).await?;
        let mut body = vec![0; n];
        s.read_exact(&mut body).await?;
        *dispatched = true;
        tokio::select! {
            biased;
            _=s.read_u8()=>anyhow::bail!("cancelled"),
            result=engine.run(c,id,&body)=>match result {
                Ok(())=>Ok(200u16),Err(Failure(403))=>Ok(403),_=>anyhow::bail!("worker failed"),
            }
        }
    };
    let status = timeout(Duration::from_nanos(end.saturating_sub(now())), work).await??;
    ensure!(now() < end && engine.child.0.try_wait()?.is_none());
    s.write_u64(id).await?;
    s.write_u16(status).await?;
    s.shutdown().await?;
    Ok(())
}

pub async fn supervise(path: &str) -> anyhow::Result<()> {
    let c: Config = toml::from_str(&fs::read_to_string(path)?)
        .map_err(|_| anyhow::anyhow!("invalid slot configuration"))?;
    ensure!(
        identifier(&c.tenant)
            && identifier(&c.generation)
            && (1..=30000).contains(&c.scan_ms)
            && (1..=64 << 20).contains(&c.body_bytes)
            && c.socket.starts_with('/')
            && c.clam.is_some() == c.rule.is_empty()
            && c.clam.is_some() == c.clamd_config.is_some()
    );
    if !cfg!(feature = "loopback-lab") {
        let uid = rustix::process::geteuid().as_raw();
        ensure!(
            uid != 0 && uid != c.proxy_uid && c.proxy_uid != 0,
            "slot needs its own unprivileged uid, distinct from proxy_uid"
        );
        let group = fs::read_to_string("/proc/self/cgroup")?;
        let root = std::path::Path::new("/sys/fs/cgroup").join(
            group
                .trim()
                .strip_prefix("0::/")
                .context("requires cgroup v2")?,
        );
        for name in ["cpu.max", "memory.max", "pids.max"] {
            ensure!(
                fs::read_to_string(root.join(name))?
                    .split_whitespace()
                    .next()
                    .context("missing bound")?
                    .parse::<u64>()?
                    > 0,
                "unbounded slot"
            );
        }
        ensure!(
            fs::read_to_string(root.join("memory.swap.max"))?.trim() == "0",
            "slot may swap payloads to disk"
        );
    }
    let key = binding(&c.tenant, &c.generation, &c.rule, c.clam.as_ref());
    ensure!(
        c.clam
            .as_ref()
            .is_none_or(|av| av.socket != c.socket && av.socket.starts_with('/'))
    );
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let service = async {
        loop {
            // A production signature database takes far longer to load than rules.
            let budget = Duration::from_secs(if c.clam.is_some() { 120 } else { 30 });
            let mut engine = timeout(budget, Engine::start(&c)).await??;
            // Listen only while ready. A caller must be refused at once during a cold
            // start instead of holding its scanner permit in an unread backlog.
            let listener = UnixListener::bind(&c.socket)?;
            fs::set_permissions(&c.socket, fs::Permissions::from_mode(0o660))?;
            eprintln!("slot ready pid={}", engine.child.0.id());
            loop {
                let (mut stream, _) = listener.accept().await?;
                if stream.peer_cred()?.uid() != c.proxy_uid {
                    continue;
                }
                let mut dispatched = false;
                if job(&c, key, &mut engine, &mut stream, &mut dispatched)
                    .await
                    .is_err()
                {
                    // An abandoned or mismatched frame never reached the engine.
                    // Keep a live idle child instead of paying for a cold start.
                    if !dispatched && engine.child.0.try_wait()?.is_none() {
                        eprintln!("slot refused frame");
                        continue;
                    }
                    fs::remove_file(&c.socket)?;
                    drop(listener);
                    // Reap first. Closing the stream tells the proxy the slot is empty.
                    drop(engine);
                    eprintln!("slot invalidated");
                    drop(stream);
                    if !cfg!(feature = "loopback-lab") {
                        anyhow::bail!("restart slot unit")
                    }
                    sleep(Duration::from_millis(50)).await;
                    break;
                }
            }
        }
    };
    let result = tokio::select! {
        biased;
        _=term.recv()=>Ok(()),
        result=service=>result,
    };
    let _ = fs::remove_file(&c.socket);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_tenants_engines_and_generations() {
        let av = Clam {
            socket: "/private/av".into(),
            version: "ClamAV test/1".into(),
        };
        let key = binding("a", "v1", &[], None);
        for other in [
            binding("b", "v1", &[], None),
            binding("a", "v2", &[], None),
            binding("a", "v1", &[], Some(&av)),
        ] {
            assert_ne!(key, other);
        }
    }

    #[tokio::test]
    async fn expired_frame_cannot_be_dispatched() {
        assert!(now() > 0);
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let key = [1; 32];
        let c = Config {
            socket: "/test".to_string(),
            proxy_uid: 1,
            tenant: "tenant".into(),
            generation: "v1".into(),
            scan_ms: 1000,
            body_bytes: 128,
            rule: vec![],
            clam: None,
            clamd_config: None,
        };
        let child = Owned(Command::new("sleep").arg("5").spawn().unwrap());
        let mut engine = Engine {
            child,
            channel: None,
        };
        a.write_all(&key).await.unwrap();
        a.write_u64(1).await.unwrap();
        a.write_u64(0).await.unwrap();
        a.write_u32(10).await.unwrap();
        let mut dispatched = false;
        assert!(
            job(&c, key, &mut engine, &mut b, &mut dispatched)
                .await
                .is_err()
        );
        assert!(!dispatched);
        drop(b);
        assert_eq!(a.read(&mut [0; 1]).await.unwrap(), 0);
    }
}
