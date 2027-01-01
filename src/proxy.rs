use crate::{
    capacity::{self, Door, Permits, Quota, Reserve, Ticket},
    http::{self, Failure, Form, Request, Result},
    metrics::Metrics,
    policy::{self, Protocol, Route, Snapshot, Tenant, Tls},
    scan::{Context, Pipeline},
};
use std::{
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Interest},
    net::TcpStream,
    sync::OwnedSemaphorePermit,
    time::{timeout, timeout_at},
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
    end: Instant,
    /// Time to send the next request.
    idle: Duration,
}
/// Absolute ends on the monotonic clock. Timers alone are not enough: after a stall
/// a late wake-up sees arrived data before it sees the expired timer.
#[derive(Clone, Copy)]
struct Ends {
    auth: Instant,
    session: Instant,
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
    end: Instant,
) -> Result<bool> {
    timeout_at(end.into(), http::read_head(r, buf))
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
        let yara = self.metrics.counts.yara_slot.quarantined.load(Relaxed);
        let clam = self.metrics.counts.clam_slot.quarantined.load(Relaxed);
        serde_json::json!({
            "yara_quarantined":yara,
            "clam_quarantined":clam,
            "scanner_degraded":u8::from(yara != 0 || clam != 0),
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
    pub async fn admit(
        &self,
        ticket: Ticket,
        stream: &TcpStream,
    ) -> Option<(OwnedSemaphorePermit, Instant)> {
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
    /// `started` opens the time to authenticate, `end` closes the session.
    pub async fn serve(
        &self,
        cfg: &Snapshot,
        stream: TcpStream,
        probation: OwnedSemaphorePermit,
        started: Instant,
        end: Instant,
    ) {
        if stream.set_nodelay(true).is_err() {
            return;
        }
        let mut client = BufReader::new(stream);
        let mut admission = Admission {
            probation: Some(probation),
            tenant: None,
            quota: None,
        };
        let ends = Ends {
            auth: started + Duration::from_millis(cfg.limits.auth_ms),
            session: end,
        };
        let result = self.start(cfg, &mut client, &mut admission, ends).await;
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
    /// The caller's session timer fires too late if a stalled task finds work first.
    fn live(&self, end: Instant) -> Result<()> {
        if Instant::now() < end {
            return Ok(());
        }
        self.metrics.counts.expired.fetch_add(1, Relaxed);
        Err(Failure(0))
    }
    async fn start(
        &self,
        cfg: &Snapshot,
        client: &mut BufReader<TcpStream>,
        admission: &mut Admission,
        ends: Ends,
    ) -> Result<()> {
        let mut buf = Buffers::default();
        let ready = tokio::select! {
            biased;
            _=cfg.revoked()=>return Ok(()),
            ready=read(client,&mut buf.request,ends.auth)=>ready,
        };
        if ready == Ok(false) || ready.is_ok() && *cfg.retired.borrow() {
            return Ok(());
        }
        let parsed = ready.and_then(|_| http::request(&buf.request, Form::Proxy, &mut buf.wire));
        let selected = parsed.and_then(|req| {
            let _timer = self.metrics.counts.policy.timer();
            let (tenant, route) = cfg.select(&req)?;
            Ok((req, tenant, route))
        });
        // Last step before the credential counts. Whatever arrives late is not judged.
        self.live(ends.session)?;
        if Instant::now() >= ends.auth {
            self.metrics.counts.auth_timeout.fetch_add(1, Relaxed);
            return Err(Failure(408));
        }
        let (req, tenant, route) = selected?;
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
        let session = Session {
            cfg,
            tenant,
            route,
            end: ends.session,
            idle: Duration::from_secs(10),
        };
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
            let idle_end = Instant::now() + s.idle;
            // No request is outstanding here. Unsolicited origin bytes can never
            // be the response to the next client request, even with pipelining.
            let ready = tokio::select! {
                biased;
                _=s.cfg.revoked()=>return Ok(()),
                idle=origin.fill_buf()=>return match idle {
                    Ok(bytes) if !bytes.is_empty()=>Err(Failure(0)),
                    _=>Ok(()),
                },
                ready=read(client,&mut buf.request,idle_end)=>ready,
            };
            if ready == Ok(false) || ready.is_ok() && *s.cfg.retired.borrow() {
                break;
            }
            let parsed = ready.and_then(|_| http::request(&buf.request, form, &mut buf.wire));
            let selected = parsed.and_then(|req| {
                let _timer = self.metrics.counts.policy.timer();
                if form == Form::Proxy {
                    let (tenant, route) = s.cfg.select(&req)?;
                    if !std::ptr::eq(tenant, s.tenant) || !std::ptr::eq(route, s.route) {
                        return Err(Failure(403));
                    }
                } else if !s.route.matches(req.host, req.port) {
                    return Err(Failure(403));
                }
                Ok(req)
            });
            // As for the first request: nothing late is judged or charged.
            self.live(s.end)?;
            if Instant::now() >= idle_end {
                return Err(Failure(408));
            }
            let req = selected?;
            let _permit = self.request(s.tenant)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Class, Isolation, Limits};
    use tokio::{io::AsyncReadExt, net::TcpListener};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const LONG: Duration = Duration::from_secs(60);

    /// One tenant without DNS capacity, so an accepted request ends in 503.
    fn lab() -> (Snapshot, Server) {
        let quota = Quota::new(Reserve {
            connections: 1,
            requests: 1,
            dns: 0,
            handshakes: 0,
            buffered_bytes: 0,
            yara: 0,
            clam: 0,
            waiters: 0,
        });
        let mut tenant = Tenant::fixture(TOKEN, quota);
        tenant.routes.push(Route {
            host: "origin.test".into(),
            port: 8000,
            protocol: Protocol::Http,
            class: Class::A,
            tls: None,
            cache: None,
            scan_unknown: false,
        });
        let cfg = Snapshot::fixture(vec![tenant], Limits::default(), Isolation::Required);
        let server = Server::new(&cfg, Metrics::start());
        (cfg, server)
    }
    fn head(token: &str) -> String {
        format!(
            "GET http://origin.test:8000/ HTTP/1.1\r\nHost: origin.test:8000\r\n\
             Proxy-Authorization: Bearer {token}\r\n\r\n"
        )
    }

    // The head is readable and the deadline over before the first poll, exactly what
    // a stalled process finds when it resumes. No sleep and no race is involved.
    #[tokio::test]
    async fn credentials_are_not_accepted_after_a_deadline() {
        let bare_line_end = "GET http://origin.test:8000/ HTTP/1.1\n";
        let unfinished = &head(TOKEN)[..60];
        let mut cases = Vec::new();
        for (request, on_time) in [
            (head(TOKEN).as_str(), 503),
            (&head(&TOKEN.replace('0', "1")), 407),
            (&head("malformed"), 407),
            (bare_line_end, 400),
        ] {
            cases.push((request.to_owned(), false, false, Some(on_time)));
            cases.push((request.to_owned(), false, true, None));
            cases.push((request.to_owned(), true, false, Some(408)));
            cases.push((request.to_owned(), true, true, None));
        }
        // Without the deadline this one would wait for the rest.
        cases.push((unfinished.to_owned(), true, false, Some(408)));
        cases.push((unfinished.to_owned(), true, true, None));
        for (request, auth_over, session_over, code) in cases {
            let (cfg, server) = lab();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            stream.readable().await.unwrap();
            let Ok(ticket) = server.unauthenticated.arrive() else {
                panic!("free budget")
            };
            let (permit, started) = server.admit(ticket, &stream).await.unwrap();
            let auth = Duration::from_millis(cfg.limits.auth_ms);
            let started = if auth_over {
                started - auth
            } else {
                started + LONG
            };
            let now = Instant::now();
            let end = if session_over { now } else { now + LONG };
            server.serve(&cfg, stream, permit, started, end).await;
            let mut answer = String::new();
            client.read_to_string(&mut answer).await.unwrap();
            let case = format!("late: {auth_over} {session_over} {request}");
            let reply = code.map_or(String::new(), |code| format!("HTTP/1.1 {code}"));
            assert!(answer.starts_with(&reply), "{case} {answer}");
            assert_eq!(answer.is_empty(), code.is_none(), "{case} {answer}");
            let quota = &cfg.tenants[0].quota;
            let admitted = quota.admitted.load(Relaxed);
            assert_eq!(admitted, u64::from(code == Some(503)), "{case}");
            assert_eq!(quota.connections.used(), 0);
            assert_eq!(server.unauthenticated.active.used(), 0);
            let counts = &server.metrics.counts;
            assert_eq!(
                (
                    counts.auth_timeout.load(Relaxed),
                    counts.expired.load(Relaxed)
                ),
                (
                    u64::from(auth_over && !session_over),
                    u64::from(session_over)
                ),
                "{case}"
            );
        }
    }

    // Plain requests authenticate again. Inspected ones rely on their CONNECT.
    #[tokio::test]
    async fn a_later_request_is_not_accepted_after_a_deadline() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Late {
            No,
            Idle,
            Session,
            Both,
        }
        let plain = |token: &str| (Protocol::Http, head(token));
        let inner = |host| {
            let text = format!("GET / HTTP/1.1\r\nHost: {host}:8000\r\n\r\n");
            (Protocol::Connect, text)
        };
        for ((protocol, request), on_time) in [
            (plain(TOKEN), None),
            (plain(&TOKEN.replace('0', "1")), Some(407)),
            (plain("malformed"), Some(407)),
            (inner("origin.test"), None),
            (inner("other.test"), Some(403)),
            ((Protocol::Connect, "GET / HTTP/1.1\n".into()), Some(400)),
        ] {
            for (late, full) in [
                (Late::No, false),
                (Late::No, true),
                (Late::Idle, false),
                (Late::Idle, true),
                (Late::Session, false),
                (Late::Session, true),
                (Late::Both, false),
            ] {
                let case = format!("{late:?} full={full} {request}");
                let (mut cfg, server) = lab();
                cfg.tenants[0].routes[0].protocol = protocol;
                let tenant = &cfg.tenants[0];
                let _busy = full.then(|| tenant.quota.requests.enter(1).unwrap());
                let (mut client, inner) = tokio::io::duplex(4096);
                let (mut origin, upstream) = tokio::io::duplex(4096);
                client.write_all(request.as_bytes()).await.unwrap();
                let now = Instant::now();
                let session = Session {
                    cfg: &cfg,
                    tenant,
                    route: &tenant.routes[0],
                    end: if matches!(late, Late::Session | Late::Both) {
                        now
                    } else {
                        now + LONG
                    },
                    idle: if matches!(late, Late::Idle | Late::Both) {
                        Duration::ZERO
                    } else {
                        LONG
                    },
                };
                let (result, sent) = tokio::join!(
                    async {
                        let (mut inner, mut upstream) =
                            (BufReader::new(inner), BufReader::new(upstream));
                        server
                            .more(&session, Buffers::default(), &mut inner, &mut upstream)
                            .await
                    },
                    // The origin leaves without a reply, which ends an accepted request.
                    async {
                        let mut sent = [0; 16];
                        let n = origin.read(&mut sent).await.unwrap();
                        drop(origin);
                        n
                    }
                );
                let code = match late {
                    Late::Session | Late::Both => 0,
                    Late::Idle => 408,
                    Late::No => on_time.unwrap_or(if full { 503 } else { 502 }),
                };
                assert_eq!(result, Err(Failure(code)), "{case}");
                let accepted = code == 502;
                assert_eq!(sent > 0, accepted, "{case}");
                let admitted = tenant.quota.admitted.load(Relaxed);
                assert_eq!(admitted, u64::from(accepted), "{case}");
                let expired = server.metrics.counts.expired.load(Relaxed);
                assert_eq!(expired, u64::from(code == 0), "{case}");
            }
        }
    }
}
