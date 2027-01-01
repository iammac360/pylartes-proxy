//! Controlled M0. A slot has separate lifecycle and data sockets. Only a
//! committed completion from the owner can release an authorized job.
use super::*;
use crate::policy::Snapshot;
use std::os::fd::AsFd;

pub fn same_slots(old: &Snapshot, next: &Snapshot) -> bool {
    let assignments = |cfg: &Snapshot| cfg.tenants.iter().filter(|t| t.workers.is_some()).count();
    assignments(old) == assignments(next)
        && old.tenants.iter().all(|t| {
            let Some(w) = &t.workers else { return true };
            next.tenants
                .iter()
                .find(|u| u.name == t.name)
                .and_then(|u| u.workers.as_ref())
                .is_some_and(|n| n.endpoints == w.endpoints && n.yara == w.yara && n.clam == w.clam)
        })
}

pub(super) struct Slot {
    path: String,
    uid: u32,
    owner: [u8; 32],
    counts: Arc<Counters>,
    av: bool,
}
impl Slot {
    pub(super) fn new(
        w: &Workers,
        path: &str,
        tenant: &str,
        av: bool,
        counts: &Arc<Counters>,
    ) -> Self {
        let e = &w.endpoints;
        let engine = if av { "clam" } else { "yara" };
        Self {
            path: path.into(),
            uid: if av {
                e.clam_uid.unwrap_or(e.uid)
            } else {
                e.uid
            },
            owner: Sha256::digest(format!("{tenant}/{}/{engine}", e.generation)).into(),
            counts: counts.clone(),
            av,
        }
    }
    async fn control(&self, op: u8) -> anyhow::Result<UnixStream> {
        let mut stream = UnixStream::connect(&self.path).await?;
        ensure!(stream.peer_cred()?.uid() == self.uid);
        stream.write_u8(op).await?;
        stream.write_all(&self.owner).await?;
        Ok(stream)
    }
    async fn confirmed(&self, epoch: &[u8; 24]) -> anyhow::Result<()> {
        let mut stream = self.control(b'Q').await?;
        stream.write_all(epoch).await?;
        let mut receipt = [0; 25];
        stream.read_exact(&mut receipt).await?;
        ensure!(receipt[0] == b'F' && receipt[1..] == epoch[..]);
        ensure!(stream.read(&mut [0]).await? == 0);
        Ok(())
    }
    pub(super) async fn scan(
        self,
        permit: Permits,
        key: [u8; 32],
        id: u64,
        end: u64,
        data: &[u8],
    ) -> Result<()> {
        let counts = self.counts.clone();
        let metrics = counts.slot(self.av).0;
        let exchange = async {
            let mut control = self.control(b'A').await?;
            control.write_u64(end).await?;
            let mut epoch = [0; 24];
            control.read_exact(&mut epoch).await?;
            // No child may be created before G. Install the cancellation guard first.
            let mut guard = Guard(Some((self, permit, epoch)));
            let slot = &guard.0.as_ref().unwrap().0;
            ensure!(now() < end);
            control.write_u8(b'G').await?;
            let supervisor = control.read_u32().await?;
            ensure!(supervisor > 0);
            let path = format!("/proc/{supervisor}/root/run/data");
            let mut s = UnixStream::connect(path).await?;
            let peer = s.peer_cred()?;
            ensure!(peer.uid() == slot.uid && peer.pid() == Some(i32::try_from(supervisor)?));
            s.write_all(&key).await?;
            s.write_u64(id).await?;
            s.write_u64(end).await?;
            s.write_u32(data.len().try_into()?).await?;
            let mut ack = [0; 32];
            s.read_exact(&mut ack).await?;
            ensure!(key == ack && now() < end);
            s.write_all(data).await?;
            let mut reply = [0; 10];
            s.read_exact(&mut reply).await?;
            ensure!(s.read(&mut [0]).await? == 0);
            let mut receipt = [0; 25];
            control.read_exact(&mut receipt).await?;
            ensure!(receipt[1..] == epoch && control.read(&mut [0]).await? == 0);
            ensure!(receipt[0] == b'D');
            guard.0.take();
            status(&reply, id).context("invalid one-job reply")
        };
        let result = timeout(Duration::from_nanos(end.saturating_sub(now())), exchange).await;
        if result.is_err() || now() >= end {
            metrics.timeouts.fetch_add(1, Relaxed);
            return Err(Failure(504));
        }
        match result {
            Ok(Ok(200)) => Ok(()),
            Ok(Ok(403)) => Err(Failure(403)),
            _ => {
                metrics.unavailable.fetch_add(1, Relaxed);
                Err(Failure(503))
            }
        }
    }
}

struct Guard(Option<(Slot, Permits, [u8; 24])>);
impl Drop for Guard {
    fn drop(&mut self) {
        let Some((slot, permit, epoch)) = self.0.take() else {
            return;
        };

        let metrics = slot.counts.slot(slot.av).0;
        metrics.overdue.fetch_add(1, Relaxed);
        metrics.held.fetch_add(1, Relaxed);
        let overdue = Overdue(slot.counts.clone(), slot.av, Instant::now());
        // The durable owner also enforces this charge across runtime shutdown.
        tokio::spawn(async move {
            let _held = permit;
            let _overdue = overdue;
            let metrics = slot.counts.slot(slot.av).0;
            // Normal cancellation keeps both permits while cleanup runs.
            if let Ok(Ok(())) = timeout(Duration::from_millis(250), slot.confirmed(&epoch)).await {
                return;
            }
            metrics.quarantines.fetch_add(1, Relaxed);
            metrics.quarantined.fetch_add(1, Relaxed);
            let mut delay = 10;
            loop {
                if let Ok(Ok(())) = timeout(Duration::from_secs(1), slot.confirmed(&epoch)).await {
                    metrics.quarantined.fetch_sub(1, Relaxed);
                    metrics.recovered.fetch_add(1, Relaxed);
                    return;
                }
                sleep(Duration::from_millis(delay)).await;
                delay = (delay * 2).min(1000);
            }
        });
    }
}

// A single fresh supervisor. fd 0 is the private parent setup channel.
// fd 1 goes directly to YARA. No content flows through the custodian.
pub fn one_job(mut args: impl Iterator<Item = String>) -> anyhow::Result<()> {
    arm_parent(&mut args)?;
    let proxy: i32 = args.next().context("missing proxy")?.parse()?;
    let mut setup = Pair::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut pid = [0; 4];
    setup.read_exact(&mut pid)?;
    let pid = u32::from_be_bytes(pid);
    let c: Config = toml::from_str(&fs::read_to_string("/slot.toml")?)
        .map_err(|_| anyhow::anyhow!("invalid job configuration"))?;
    ensure!(
        identifier(&c.tenant)
            && identifier(&c.generation)
            && (1..=30000).contains(&c.scan_ms)
            && (1..=64 << 20).contains(&c.body_bytes)
            && c.clam.is_some() == c.rule.is_empty()
            && c.socket == "/run/data"
    );
    let key = binding(&c.tenant, &c.generation, &c.rule, c.clam.as_ref());
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let channel = if let Some(av) = &c.clam {
                ensure!(av.socket == "/run/clam");
                while scan::probe(av, Some(pid)).await.is_err() {
                    sleep(Duration::from_millis(5)).await;
                }
                None
            } else {
                let stream = Pair::from(io::stdout().as_fd().try_clone_to_owned()?);
                stream.set_nonblocking(true)?;
                let mut channel = UnixStream::from_std(stream)?;
                let init = serde_json::to_vec(&(&c.tenant, &c.rule))?;
                channel.write_u32(init.len().try_into()?).await?;
                channel.write_all(&init).await?;
                ensure!(channel.read_u8().await? == 1);
                Some(channel)
            };
            let mut engine = Engine {
                child: Parentage::Custodian(pid),
                channel,
            };
            let listener = UnixListener::bind(&c.socket)?;
            setup.write_all(b"R")?;
            let (mut s, _) = listener.accept().await?;
            drop(listener);
            ensure!(s.peer_cred()?.pid() == Some(proxy));
            let mut progress = Progress {
                id: 0,
                phase: Phase::Idle,
            };
            job(&c, key, &mut engine, &mut s, &mut progress).await?;
            setup.write_all(b"E")?;
            // Keep both processes live until the custodian observes completion.
            std::future::pending::<anyhow::Result<()>>().await
        })
}
