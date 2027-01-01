#![forbid(unsafe_code)]
mod capacity;
mod http;
mod metrics;
mod policy;
mod proxy;
mod scan;
mod worker;
#[cfg(feature = "alloc-stats")]
#[global_allocator]
static ALLOC: &stats_alloc::StatsAlloc<std::alloc::System> = &stats_alloc::INSTRUMENTED_SYSTEM;

use arc_swap::ArcSwap;
use capacity::Ledger;
use metrics::Metrics;
use policy::Snapshot;
use proxy::Server;
use std::{
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    task::JoinSet,
    time::{timeout, timeout_at},
};

async fn reload(
    mut hup: tokio::signal::unix::Signal,
    path: String,
    active: Arc<ArcSwap<Snapshot>>,
    server: Arc<Server>,
    mut ledger: Ledger,
) -> anyhow::Result<()> {
    let mut previous: std::sync::Weak<Snapshot> = Default::default();
    while hup.recv().await.is_some() {
        // Bound live generations even if old clients keep tunnels open.
        if previous.strong_count() != 0 {
            server.metrics.counts.reload_failed.fetch_add(1, Relaxed);
            server
                .metrics
                .event("reload rejected previous generation still draining".into());
            continue;
        }
        let file = path.clone();
        let candidate = tokio::task::spawn_blocking(move || policy::load(&file)).await;
        match candidate {
            Ok(Ok(mut next))
                if next.listen == active.load().listen
                    && next.isolation == active.load().isolation
                    && next.reserved == active.load().reserved
                    && next.limits == active.load().limits =>
            {
                #[cfg(feature = "loopback-lab")]
                if next.isolation == policy::Isolation::Custodied
                    && !worker::same_slots(&active.load(), &next)
                {
                    server.metrics.counts.reload_failed.fetch_add(1, Relaxed);
                    server
                        .metrics
                        .event("reload rejected changed custody assignment".into());
                    continue;
                }
                if let Err(reason) = ledger.bind(&mut next) {
                    server.metrics.counts.reload_failed.fetch_add(1, Relaxed);
                    server.metrics.event(format!("reload rejected {reason}"));
                    continue;
                }
                let old = active.swap(Arc::new(next));
                old.retired.send_replace(true);
                previous = Arc::downgrade(&old);
                server.metrics.event(format!(
                    "reload activated version={}",
                    active.load().version
                ));
            }
            _ => {
                server.metrics.counts.reload_failed.fetch_add(1, Relaxed);
                server.metrics.event(
                    "reload rejected invalid candidate or changed listener/isolation/limits".into(),
                );
            }
        }
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some(mode @ ("--yara-worker" | "--av-worker")) => return worker::child(mode, args),
        #[cfg(feature = "loopback-lab")]
        Some("--job-supervisor") => return worker::one_job(args),
        Some("--slot") => {
            let path = args
                .next()
                .ok_or_else(|| anyhow::anyhow!("missing slot configuration"))?;
            return tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(worker::supervise(&path));
        }
        _ => {}
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(run());
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

async fn run() -> anyhow::Result<()> {
    let path = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: pylartes CONFIG.toml"))?;
    let mut cfg = policy::load(&path)?;
    let mut ledger = Ledger::default();
    ledger.bind(&mut cfg)?;
    let socket = if cfg.listen.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    socket.bind(cfg.listen)?;
    let listener = socket.listen(cfg.limits.connections.min(1024) as u32)?;
    let mut sample = signal(SignalKind::user_defined1())?;
    let hup = signal(SignalKind::hangup())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let age = Duration::from_secs(cfg.limits.session_secs);
    let server = Arc::new(Server::new(&cfg, Metrics::start()));
    let active = Arc::new(ArcSwap::from_pointee(cfg));
    let mut reload = tokio::spawn(reload(hup, path, active.clone(), server.clone(), ledger));
    let mut tasks = JoinSet::new();
    let mut report = tokio::time::interval(Duration::from_secs(5));
    eprintln!(
        "ready listen={} lab={} isolation={:?} version={}",
        listener.local_addr()?,
        cfg!(feature = "loopback-lab"),
        active.load().isolation,
        active.load().version
    );
    let ended = |result: Result<(), tokio::task::JoinError>| {
        if result.is_err() {
            server.metrics.event("session aborted".into());
        }
    };
    loop {
        // Under constant arrivals the branch below may lag behind. Finished
        // sessions have already returned their permits.
        while let Some(result) = tasks.try_join_next() {
            ended(result);
        }
        tokio::select! {
            _=term.recv()=>break,
            _=sample.recv()=>{
                #[cfg(feature="alloc-stats")]
                let alloc = Some(ALLOC.stats().allocations);
                #[cfg(not(feature="alloc-stats"))]
                let alloc: Option<usize> = None;
                server.metrics.event(format!("sample {}",serde_json::json!({
                    "counts": &*server.metrics.counts, "allocations":alloc,
                    "bounds_us": metrics::BOUNDS_US,
                    "isolation": active.load().isolation,
                    "gauges": server.gauges(tasks.len()),
                    "global": server.ceiling(),
                    "tenants": active.load().tenants.iter().map(|t| t.quota.json(&t.name)).collect::<Vec<_>>(),
                })));
            },
            _=interrupt.recv()=>break,
            result=&mut reload=>{result??; break;},
            _=report.tick()=>server.metrics.event(format!("metrics active={} {:?}",tasks.len(),server.metrics.counts)),
            Some(result)=tasks.join_next(), if !tasks.is_empty()=>ended(result),
            accept=listener.accept()=>{
                let (stream,_)=match accept {
                    Ok(pair)=>pair,
                    Err(_)=>{tokio::time::sleep(Duration::from_millis(50)).await;continue;}
                };
                let Ok(ticket)=server.unauthenticated.arrive() else {
                    server.metrics.counts.shed.fetch_add(1,Relaxed);
                    continue;
                };
                let end=ticket.arrived()+age;
                let server=server.clone();
                let active=active.clone();
                tasks.spawn(async move{
                    let session=async {
                        let Some((probation,started))=server.admit(ticket,&stream).await else {return};
                        server.metrics.counts.accepted.fetch_add(1,Relaxed);
                        // Loaded after the wait. A queued socket must not delay a reload
                        // or authenticate against a retired policy.
                        let cfg=active.load_full();
                        server.serve(&cfg,stream,probation,started,end).await;
                    };
                    if timeout_at(end.into(),session).await.is_err(){
                        server.metrics.counts.expired.fetch_add(1,Relaxed);
                    }
                });
            }
        }
    }
    drop(listener);
    server.unauthenticated.close();
    reload.abort();
    let _ = timeout(Duration::from_secs(3), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.shutdown().await;
    #[cfg(feature = "alloc-stats")]
    server.metrics.event(format!("alloc {:?}", ALLOC.stats()));
    server
        .metrics
        .event(format!("final {:?}", server.metrics.counts));
    server.metrics.drain().await;
    Ok(())
}
