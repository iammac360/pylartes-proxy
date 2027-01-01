use crate::{
    capacity::{self, Door, Permits, Quota, Reserve, Ticket},
    http::{self, Failure, Form, Request, Result},
    metrics::Metrics,
    policy::{self, Protocol, Route, Snapshot, Tenant, Tls},
    scan::{Context, Pipeline},
};
use std::{
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Interest},
    net::TcpStream,
    sync::OwnedSemaphorePermit,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, rustls::pki_types::ServerName};

pub struct Server {
    pub metrics: Metrics,
    /// Sockets without a tenant. Under reservations an authenticated session
    /// leaves this budget, otherwise it is the ceiling for every session.
    pub unauthenticated: Door,
    reserved: bool,
    global: Quota,
    pipeline: Pipeline,
}
/// Socket ownership, kept until the last byte or error is written.
struct Admission {
    // Drops first. A socket admitted in its place must find the tenant's unit free.
    tenant: Option<Permits>,
    probation: Option<OwnedSemaphorePermit>,
    /// Set with the identity, so a denial counts for the right tenant.
    quota: Option<Arc<Quota>>,
}
struct Session<'a> {
    cfg: &'a Snapshot,
    tenant: &'a Tenant,
    route: &'a Route,
}
#[derive(Default)]
struct Buffers {
    request: Vec<u8>,
    response: Vec<u8>,
    wire: Vec<u8>,
}

async fn read<R: AsyncRead + Unpin>(
    r: &mut BufReader<R>,
    buf: &mut Vec<u8>,
    limit: Duration,
) -> Result<bool> {
    timeout(limit, http::read_head(r, buf))
        .await
        .map_err(|_| Failure(408))?
}

impl Server {
    pub fn new(cfg: &Snapshot, metrics: Metrics) -> Self {
        let l = &cfg.limits;
        Self {
            metrics,
            unauthenticated: Door::new(
                if cfg.reserved {
                    l.unauthenticated
                } else {
                    l.connections
                },
                l.auth_waiters,
                // A wait may not outlast the session it belongs to.
                Duration::from_millis(l.auth_queue_ms).min(Duration::from_secs(l.session_secs)),
            ),
            reserved: cfg.reserved,
            global: Quota::new(Reserve::global(l)),
            pipeline: Pipeline::new(l),
        }
    }
    pub fn gauges(&self, active: usize) -> serde_json::Value {
        let g = &self.global;
        serde_json::json!({
            "active_connections":active,
            "in_flight":g.requests.used(),
            "dns":g.dns.used(),
            "handshakes":g.handshakes.used(),
            "buffered_bytes":g.bytes.used(),
            "buffer_limit_bytes":g.bytes.limit(),
            "unauthenticated":self.unauthenticated.active.used(),
            "unauthenticated_waiting":self.unauthenticated.waiting.used(),
            "yara_occupied":g.yara.active.used(),
            "yara_waiting":g.yara.waiting.used(),
            "clam_occupied":g.clam.active.used(),
            "clam_waiting":g.clam.waiting.used(),
            "yara_overdue":self.metrics.counts.yara_slot.held.load(Relaxed),
            "clam_overdue":self.metrics.counts.clam_slot.held.load(Relaxed),
        })
    }
    /// Under reservations a refusal here means a broken guarantee.
    pub fn ceiling(&self) -> serde_json::Value {
        let mut row = self.global.json("global");
        row["unauthenticated"] = self.unauthenticated.json();
        row
    }
    async fn finish<W: AsyncWrite + Unpin>(&self, client: &mut W, result: Result<()>) {
        let Err(Failure(code)) = result else {
            return;
        };
        self.metrics.counts.denied.fetch_add(1, Relaxed);
        if code == 503 {
            self.metrics.counts.shed.fetch_add(1, Relaxed);
        }
        self.metrics.event(format!("reject status={code}"));
        if code != 0 {
            let auth = if code == 407 {
                "Proxy-Authenticate: Bearer\r\n"
            } else {
                ""
            };
            let response = format!(
                "HTTP/1.1 {code} Rejected\r\n{auth}Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = timeout(
                Duration::from_secs(1),
                client.write_all(response.as_bytes()),
            )
            .await;
        }
    }
    /// Waits for the unauthenticated budget. Nothing is read or answered here and
    /// no policy is pinned. A client that stops sending has given up: serving it
    /// later could repeat a request that it already retried elsewhere. Best effort,
    /// because the close of a client stays hidden behind a full receive window.
    pub async fn admit(&self, ticket: Ticket, stream: &TcpStream) -> Option<OwnedSemaphorePermit> {
        // Never subscribed to priority data, so this resolves when the peer closes.
        let gone = async {
            let _ = stream.ready(Interest::PRIORITY).await;
        };
        let admitted = self.unauthenticated.admit(ticket, gone).await;
        if let Err(Failure(503)) = admitted {
            self.metrics.counts.shed.fetch_add(1, Relaxed);
        }
        admitted.ok()
    }
    pub async fn serve(&self, cfg: &Snapshot, stream: TcpStream, probation: OwnedSemaphorePermit) {
        if stream.set_nodelay(true).is_err() {
            return;
        }
        let mut client = BufReader::new(stream);
        let mut admission = Admission {
            probation: Some(probation),
            tenant: None,
            quota: None,
        };
        let result = self.start(cfg, &mut client, &mut admission).await;
        if let Some(quota) = &admission.quota {
            self.ended(quota, &result);
        }
        self.finish(&mut client, result).await;
    }
    fn ended(&self, quota: &Quota, result: &Result<()>) {
        if result.is_err() {
            quota.rejected.fetch_add(1, Relaxed);
            self.global.rejected.fetch_add(1, Relaxed);
        }
    }
    fn request(&self, tenant: &Tenant) -> Result<Permits> {
        let permits = capacity::admit(&tenant.quota.requests, &self.global.requests, 1)?;
        tenant.quota.admitted.fetch_add(1, Relaxed);
        self.global.admitted.fetch_add(1, Relaxed);
        Ok(permits)
    }
    async fn start(
        &self,
        cfg: &Snapshot,
        client: &mut BufReader<TcpStream>,
        admission: &mut Admission,
    ) -> Result<()> {
        let mut buf = Buffers::default();
        let ready = tokio::select! {
            biased;
            _=cfg.revoked()=>return Ok(()),
            ready=read(client,&mut buf.request,Duration::from_millis(cfg.limits.auth_ms))=>
                ready.inspect_err(|e| if e.0==408 {
                    self.metrics.counts.auth_timeout.fetch_add(1,Relaxed);
                })?,
        };
        if !ready || *cfg.retired.borrow() {
            return Ok(());
        }
        let req = http::request(&buf.request, Form::Proxy, &mut buf.wire)?;
        let policy_timer = self.metrics.counts.policy.timer();
        let (tenant, route) = cfg.select(&req)?;
        drop(policy_timer);
        // Identity is server-bound from here. Nothing earlier charges a tenant.
        admission.quota = Some(tenant.quota.clone());
        admission.tenant = Some(capacity::admit(
            &tenant.quota.connections,
            &self.global.connections,
            1,
        )?);
        if self.reserved {
            admission.probation = None;
        }
        let permit = self.request(tenant)?;
        let session = Session { cfg, tenant, route };
        self.metrics.event(format!(
            "route tenant={} class={:?} protocol={:?} version={}",
            tenant.name, route.class, route.protocol, cfg.version
        ));
        if req.body.length > cfg.limits.body_bytes {
            return Err(Failure(413));
        }
        let mut upstream = policy::dial(
            route,
            capacity::admit(&tenant.quota.dns, &self.global.dns, 1)?,
        )
        .await?;
        if *cfg.retired.borrow() {
            return Err(Failure(403));
        }
        if route.protocol == Protocol::Http {
            let mut origin = BufReader::with_capacity(32 * 1024, upstream);
            let close = self
                .exchange(
                    &session,
                    &req,
                    &mut buf.response,
                    &mut buf.wire,
                    client,
                    &mut origin,
                )
                .await?;
            drop(permit);
            if close {
                return Ok(());
            }
            return self.more(&session, buf, client, &mut origin).await;
        }
        const OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        if let Some(tls) = &route.tls {
            let slot = capacity::admit(&tenant.quota.handshakes, &self.global.handshakes, 1)?;
            tls.validate_leaf(&route.host).map_err(|_| Failure(502))?;
            let name = ServerName::try_from(route.host.clone()).map_err(|_| Failure(502))?;
            let handshake = self.metrics.counts.tls_upstream.timer();
            let origin = timeout(
                Duration::from_secs(5),
                TlsConnector::from(tls.client.clone()).connect(name, upstream),
            )
            .await
            .map_err(|_| Failure(504))??;
            drop(handshake);
            if *cfg.retired.borrow() {
                return Err(Failure(403));
            }
            client.write_all(OK).await.map_err(|_| Failure(0))?;
            drop(permit);
            // CONNECT has committed. Never write plaintext errors after this boundary.
            let inner = self
                .accept(tls, client, route)
                .await
                .map_err(|_| Failure(0))?;
            drop(slot);
            let mut inner = BufReader::new(inner);
            let result = self
                .more(
                    &session,
                    buf,
                    &mut inner,
                    &mut BufReader::with_capacity(16 * 1024, origin),
                )
                .await;
            self.ended(&tenant.quota, &result);
            self.finish(&mut inner, result).await;
            let _ = inner.shutdown().await;
        } else {
            if *cfg.retired.borrow() {
                return Err(Failure(403));
            }
            client.write_all(OK).await.map_err(|_| Failure(0))?;
            drop(permit);
            self.metrics.counts.tls_bypass.fetch_add(1, Relaxed);
            self.metrics.event(format!(
                "opaque-connect tenant={} version={}",
                tenant.name, cfg.version
            ));
            tokio::select! {
                biased;
                _=cfg.revoked()=>return Ok(()),
                result = tokio::io::copy_bidirectional_with_sizes(client, &mut upstream, 8 * 1024, 32 * 1024)=>{result.map_err(|_|Failure(0))?;}
            }
            self.metrics.counts.completed.fetch_add(1, Relaxed);
            tenant.quota.completed.fetch_add(1, Relaxed);
            self.global.completed.fetch_add(1, Relaxed);
        }
        Ok(())
    }

    async fn accept<'a>(
        &self,
        tls: &Tls,
        client: &'a mut BufReader<TcpStream>,
        route: &Route,
    ) -> Result<tokio_rustls::server::TlsStream<&'a mut BufReader<TcpStream>>> {
        let _timer = self.metrics.counts.tls_downstream.timer();
        let stream = timeout(
            Duration::from_secs(5),
            TlsAcceptor::from(tls.server.clone()).accept(client),
        )
        .await
        .map_err(|_| Failure(504))??;
        if !stream
            .get_ref()
            .1
            .server_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(&route.host))
        {
            return Err(Failure(403));
        }
        Ok(stream)
    }

    async fn more<C: AsyncRead + AsyncWrite + Unpin, U: AsyncRead + AsyncWrite + Unpin>(
        &self,
        s: &Session<'_>,
        mut buf: Buffers,
        client: &mut BufReader<C>,
        origin: &mut BufReader<U>,
    ) -> Result<()> {
        let form = if s.route.protocol == Protocol::Http {
            Form::Proxy
        } else {
            Form::Inner
        };
        loop {
            // No request is outstanding here. Unsolicited origin bytes can never
            // be the response to the next client request, even with pipelining.
            let ready = tokio::select! {
                biased;
                _=s.cfg.revoked()=>return Ok(()),
                idle=origin.fill_buf()=>return match idle {
                    Ok(bytes) if !bytes.is_empty()=>Err(Failure(0)),
                    _=>Ok(()),
                },
                ready=read(client,&mut buf.request,Duration::from_secs(10))=>ready?,
            };
            if !ready || *s.cfg.retired.borrow() {
                break;
            }
            let _permit = self.request(s.tenant)?;
            let req = http::request(&buf.request, form, &mut buf.wire)?;
            let policy_timer = self.metrics.counts.policy.timer();
            if form == Form::Proxy {
                let (tenant, route) = s.cfg.select(&req)?;
                if !std::ptr::eq(tenant, s.tenant) || !std::ptr::eq(route, s.route) {
                    return Err(Failure(403));
                }
            } else if !s.route.matches(req.host, req.port) {
                return Err(Failure(403));
            }
            drop(policy_timer);
            if self
                .exchange(s, &req, &mut buf.response, &mut buf.wire, client, origin)
                .await?
            {
                break;
            }
        }
        Ok(())
    }

    async fn exchange<C: AsyncRead + AsyncWrite + Unpin, U: AsyncRead + AsyncWrite + Unpin>(
        &self,
        s: &Session<'_>,
        req: &Request<'_>,
        response: &mut Vec<u8>,
        wire: &mut Vec<u8>,
        client: &mut BufReader<C>,
        origin: &mut BufReader<U>,
    ) -> Result<bool> {
        let _timer = self.metrics.counts.exchange.timer();
        let ctx = Context {
            global: &self.global,
            tenant: s.tenant,
            route: s.route,
            metrics: &self.metrics,
            path: req.path,
            method: req.method,
            version: &s.cfg.version,
            retired: &s.cfg.retired,
        };
        // An exchange timeout may follow partial delivery. Close without adding bytes.
        timeout(Duration::from_secs(45), async {
            self.pipeline
                .transfer(&ctx, &req.body, wire, client, origin)
                .await?;
            if !http::read_head(origin, response)
                .await
                .map_err(|_| Failure(502))?
            {
                return Err(Failure(502));
            }
            let res = http::response(response, req.method == "HEAD", req.close, wire)
                .map_err(|_| Failure(502))?;
            if origin.buffer().len() > res.body.length {
                return Err(Failure(502));
            }
            self.pipeline
                .transfer(&ctx, &res.body, wire, origin, client)
                .await?;
            self.metrics.counts.completed.fetch_add(1, Relaxed);
            s.tenant.quota.completed.fetch_add(1, Relaxed);
            self.global.completed.fetch_add(1, Relaxed);
            if res.status >= 500 {
                self.metrics
                    .event(format!("upstream status={}", res.status));
            }
            Ok(res.close)
        })
        .await
        .map_err(|_| Failure(0))?
    }
}
