use crate::{
    http::{self, Failure, Form, Request, Result},
    metrics::Metrics,
    policy::{self, Limits, Protocol, Route, Snapshot, Tenant, Tls},
    scan::{Context, Pipeline},
};
use std::{
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, rustls::pki_types::ServerName};

pub struct Server {
    pub metrics: Metrics,
    requests: Semaphore,
    dns: Arc<Semaphore>,
    handshakes: Semaphore,
    pipeline: Pipeline,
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

async fn read<R: AsyncRead + Unpin>(r: &mut BufReader<R>, buf: &mut Vec<u8>) -> Result<bool> {
    timeout(Duration::from_secs(10), http::read_head(r, buf))
        .await
        .map_err(|_| Failure(408))?
}

impl Server {
    pub fn new(l: &Limits, metrics: Metrics) -> Self {
        Self {
            metrics,
            requests: Semaphore::new(l.requests),
            dns: Arc::new(Semaphore::new(l.dns)),
            handshakes: Semaphore::new(l.handshakes),
            pipeline: Pipeline::new(l),
        }
    }
    pub fn gauges(&self, l: &Limits, active: usize) -> serde_json::Value {
        let [yara, clam] = self.pipeline.gauges();
        serde_json::json!({
            "active_connections":active,
            "in_flight":l.requests-self.requests.available_permits(),
            "dns":l.dns-self.dns.available_permits(),
            "handshakes":l.handshakes-self.handshakes.available_permits(),
            "buffered_bytes":l.buffered_bytes-self.pipeline.available_bytes(),
            "buffer_limit_bytes":l.buffered_bytes,
            "yara_occupied":yara.0,
            "yara_waiting":yara.1,
            "clam_occupied":clam.0,
            "clam_waiting":clam.1,
        })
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
    pub async fn serve(&self, cfg: &Snapshot, stream: TcpStream) {
        if stream.set_nodelay(true).is_err() {
            return;
        }
        let mut client = BufReader::new(stream);
        let result = self.start(cfg, &mut client).await;
        self.finish(&mut client, result).await;
    }
    async fn start(&self, cfg: &Snapshot, client: &mut BufReader<TcpStream>) -> Result<()> {
        let mut buf = Buffers::default();
        let ready = tokio::select! {
            biased;
            _=cfg.revoked()=>return Ok(()),
            ready=read(client,&mut buf.request)=>ready?,
        };
        if !ready || *cfg.retired.borrow() {
            return Ok(());
        }
        let permit = self.requests.try_acquire().map_err(|_| Failure(503))?;
        let req = http::request(&buf.request, Form::Proxy, &mut buf.wire)?;
        let policy_timer = self.metrics.counts.policy.timer();
        let (tenant, route) = cfg.select(&req)?;
        drop(policy_timer);
        let session = Session { cfg, tenant, route };
        self.metrics.event(format!(
            "route tenant={} class={:?} protocol={:?} version={}",
            tenant.name, route.class, route.protocol, cfg.version
        ));
        if req.body.length > cfg.limits.body_bytes {
            return Err(Failure(413));
        }
        let mut upstream = policy::dial(route, &self.dns).await?;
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
            let slot = self.handshakes.try_acquire().map_err(|_| Failure(503))?;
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
                ready=read(client,&mut buf.request)=>ready?,
            };
            if !ready || *s.cfg.retired.borrow() {
                break;
            }
            let _permit = self.requests.try_acquire().map_err(|_| Failure(503))?;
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
