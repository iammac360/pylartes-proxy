use crate::{
    capacity::{Permits, Quota, Reserve},
    http::{Failure, Request, Result, hostname},
    scan::{self, Literal, Verdicts},
};
use anyhow::{Context, ensure};
use rustix::process::{Resource, getrlimit};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::net::ToSocketAddrs;
use std::{
    collections::HashSet, fs, io::BufReader, net::SocketAddr, os::unix::fs::PermissionsExt,
    sync::Arc, time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    listen: SocketAddr,
    #[serde(default)]
    isolation: Isolation,
    #[serde(default)]
    limits: Limits,
    tenant: Vec<TenantFile>,
}
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub connections: usize,
    pub unauthenticated: usize,
    pub auth_ms: u64,
    /// Sockets that may wait for the unauthenticated budget. Zero closes them.
    pub auth_waiters: usize,
    pub auth_queue_ms: u64,
    pub requests: usize,
    pub dns: usize,
    pub handshakes: usize,
    pub body_bytes: usize,
    pub buffered_bytes: usize,
    pub yara: usize,
    pub clam: usize,
    pub waiters: usize,
    pub queue_ms: u64,
    pub scan_ms: u64,
    pub session_secs: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 256,
            unauthenticated: 32,
            auth_ms: 2000,
            auth_waiters: 0,
            auth_queue_ms: 4000,
            requests: 128,
            dns: 16,
            handshakes: 16,
            body_bytes: 8 << 20,
            buffered_bytes: 64 << 20,
            yara: 4,
            clam: 4,
            waiters: 16,
            queue_ms: 50,
            scan_ms: 3000,
            session_secs: 300,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantFile {
    name: String,
    token_sha256: String,
    route: Vec<RouteFile>,
    reserve: Option<Reserve>,
    workers: Option<crate::worker::Endpoints>,
    #[serde(default)]
    rule: Vec<Literal>,
    clam: Option<Clam>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clam {
    pub socket: String,
    pub version: String,
}

/// Required admits only supervised scanner slots. Preview additionally accepts an
/// operator's shared clamd, whose work the proxy can neither bound nor terminate.
#[derive(Clone, Copy, Default, Deserialize, serde::Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    #[default]
    Required,
    Preview,
    #[cfg(feature = "loopback-lab")]
    Custodied,
}
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Debug)]
pub enum Class {
    A,
    B,
    C,
    D,
    E,
}
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Http,
    Connect,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    host: String,
    port: u16,
    protocol: Protocol,
    class: Class,
    inspect: Option<Inspect>,
    #[serde(default)]
    cache_entries: usize,
    cache_max_bytes: Option<usize>,
    #[serde(default)]
    scan_unknown: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inspect {
    consent: bool,
    certificate: String,
    key: String,
    upstream_ca: Option<String>,
    inspection_ca: String,
}
pub struct Tls {
    pub server: Arc<ServerConfig>,
    pub client: Arc<ClientConfig>,
    leaf: Arc<tokio_rustls::rustls::sign::CertifiedKey>,
    verifier: Arc<tokio_rustls::rustls::client::WebPkiServerVerifier>,
}
pub struct Route {
    pub host: String,
    pub port: u16,
    pub protocol: Protocol,
    pub class: Class,
    pub tls: Option<Tls>,
    pub cache: Option<Verdicts>,
    pub scan_unknown: bool,
}
pub struct Tenant {
    pub name: String,
    digest: [u8; 32],
    pub routes: Vec<Route>,
    pub rules: Option<Arc<scan::Rules>>,
    pub workers: Option<crate::worker::Workers>,
    /// Shared daemon without a termination boundary. Set only under preview isolation.
    pub shared_clam: Option<Clam>,
    /// Replaced by the live quota when the ledger accepts this snapshot.
    pub quota: Arc<Quota>,
}
pub struct Snapshot {
    pub listen: SocketAddr,
    pub isolation: Isolation,
    /// Every tenant holds an explicit non-borrowing reservation.
    pub reserved: bool,
    pub limits: Limits,
    pub tenants: Vec<Tenant>,
    pub version: String,
    pub retired: tokio::sync::watch::Sender<bool>,
}
impl Snapshot {
    pub async fn revoked(&self) {
        let mut rx = self.retired.subscribe();
        let _ = rx.wait_for(|retired| *retired).await;
    }
}

fn private(path: &str) -> anyhow::Result<std::io::Take<fs::File>> {
    use std::io::Read;
    let file = fs::File::open(path)?;
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.permissions().mode() & 0o077 == 0 && m.len() <= 1 << 20,
        "config and private keys must be regular owner-only files up to 1 MiB"
    );
    // Keep a hard read limit even if the underlying file grows after stat.
    Ok(file.take((1 << 20) + 1))
}
fn certificates(path: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    use std::io::Read;
    let f = fs::File::open(path)?;
    ensure!(f.metadata()?.is_file(), "invalid certificate source");
    let mut pem = Vec::new();
    f.take((1 << 20) + 1).read_to_end(&mut pem)?;
    ensure!(pem.len() <= 1 << 20, "oversized certificate file");
    let v = CertificateDer::pem_slice_iter(&pem).collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(v.len() <= 128, "too many certificates");
    ensure!(!v.is_empty(), "missing certificate");
    Ok(v)
}
fn trust(path: &str) -> anyhow::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for c in certificates(path)? {
        roots.add(c)?;
    }
    Ok(roots)
}
impl Tls {
    pub fn validate_leaf(&self, host: &str) -> anyhow::Result<()> {
        use tokio_rustls::rustls::{
            client::danger::ServerCertVerifier,
            pki_types::{ServerName, UnixTime},
        };
        let chain = &self.leaf.cert;
        self.verifier.verify_server_cert(
            &chain[0],
            &chain[1..],
            &ServerName::try_from(host)?,
            &[],
            UnixTime::now(),
        )?;
        Ok(())
    }
}
fn tls(host: &str, t: Inspect) -> anyhow::Result<Tls> {
    use tokio_rustls::rustls::{
        client::{Resumption, WebPkiServerVerifier},
        server::{NoServerSessionStorage, ResolvesServerCertUsingSni},
        sign::CertifiedKey,
    };
    ensure!(t.consent, "explicit inspection consent required");
    let key = PrivateKeyDer::from_pem_reader(&mut BufReader::new(private(&t.key)?))?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let leaf = CertifiedKey::from_der(certificates(&t.certificate)?, key, &provider)?;
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(trust(&t.inspection_ca)?),
        provider.clone(),
    )
    .build()?;
    let mut resolver = ResolvesServerCertUsingSni::new();
    resolver.add(host, leaf.clone())?;
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    let roots = if let Some(path) = t.upstream_ca {
        trust(&path)?
    } else {
        RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    };
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Reauthenticate every new association, including after certificate rotation.
    client.resumption = Resumption::disabled();
    server.session_storage = Arc::new(NoServerSessionStorage {});
    server.send_tls13_tickets = 0;
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    server.alpn_protocols = client.alpn_protocols.clone();
    let tls = Tls {
        client: Arc::new(client),
        server: Arc::new(server),
        leaf: Arc::new(leaf),
        verifier,
    };
    tls.validate_leaf(host)?;
    Ok(tls)
}

pub fn identifier(s: &str) -> bool {
    (1..=48).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
pub fn load(path: &str) -> anyhow::Result<Snapshot> {
    let raw = std::io::read_to_string(private(path)?)?;
    ensure!(raw.len() <= 1 << 20, "oversized configuration");
    let cfg: File = toml::from_str(&raw)
        .map_err(|_| anyhow::anyhow!("invalid configuration or unknown field"))?;
    ensure!(
        cfg.listen.ip().is_loopback() && (1..=64).contains(&cfg.tenant.len()),
        "loopback listener and 1..64 tenants required"
    );
    let l = &cfg.limits;
    ensure!(
        [
            l.connections,
            l.unauthenticated,
            l.requests,
            l.dns,
            l.handshakes,
            l.yara,
            l.clam,
            l.waiters
        ]
        .iter()
        .all(|n| (1..=65536).contains(n))
            // Lookups share Tokio's 512 blocking threads with reloads and hashing.
            && l.dns <= 256
            && (1..=64 << 20).contains(&l.body_bytes)
            && (l.body_bytes..=512 << 20).contains(&l.buffered_bytes)
            && (1..=10000).contains(&l.auth_ms)
            && l.auth_waiters <= 65536
            && (1..=10000).contains(&l.auth_queue_ms)
            && (1..=1000).contains(&l.queue_ms)
            && (1..=30000).contains(&l.scan_ms)
            && (1..=3600).contains(&l.session_secs),
        "invalid limits"
    );
    let mut tenants: Vec<Tenant> = Vec::new();
    let mut cache_capacity = 0;
    let preview = cfg.isolation == Isolation::Preview;
    #[cfg(feature = "loopback-lab")]
    let custody = cfg.isolation == Isolation::Custodied;
    #[cfg(not(feature = "loopback-lab"))]
    let custody = false;
    let mut slots = HashSet::new();
    let reserved = cfg.tenant.iter().any(|t| t.reserve.is_some());
    ensure!(
        cfg.tenant.iter().all(|t| t.reserve.is_some() == reserved),
        "reserve must cover every tenant or none"
    );
    ensure!(
        reserved || preview || cfg.tenant.len() == 1,
        "multiple tenants require reserve unless isolation = \"preview\""
    );
    // Shared mode gives the whole connection ceiling to the same budget.
    ensure!(
        reserved || l.auth_waiters == 0,
        "auth_waiters requires reserve"
    );
    if reserved && let Some(files) = getrlimit(Resource::Nofile).current {
        // Each session may hold a client and an origin socket. Scans add two more.
        // A lookup can outlive its session with a resolver socket.
        let sockets = (2 * (l.connections + l.yara + l.clam) + l.dns) as u64 + 64;
        ensure!(
            sockets <= files,
            "reservations need a file descriptor limit of at least {sockets}"
        );
    }
    for t in cfg.tenant {
        let digest = decode(&t.token_sha256).context("expected SHA-256 token digest")?;
        ensure!(
            identifier(&t.name)
                && !tenants
                    .iter()
                    .any(|v| v.name == t.name || v.digest == digest),
            "invalid or duplicate tenant/credential"
        );
        ensure!(
            (1..=256).contains(&t.route.len()),
            "expected 1..256 routes per tenant"
        );
        let workers = t
            .workers
            .map(|e| {
                crate::worker::Workers::new(e, &t.name, &t.rule, t.clam.as_ref(), preview, custody)
            })
            .transpose()?;
        ensure!(
            workers
                .iter()
                .flat_map(|w| w.paths())
                .all(|p| slots.insert(p.to_owned())),
            "worker endpoints must be exclusive to one tenant and engine"
        );
        let supervised = |av| workers.as_ref().is_some_and(|w| w.has(av));
        ensure!(
            t.clam.is_none() || supervised(true) || preview,
            "shared scanner socket requires isolation = \"preview\""
        );
        let rules = scan::compile(&t.name, &t.rule)?.map(Arc::new);
        if let Some(c) = &t.clam {
            ensure!(
                c.socket.starts_with('/')
                    && c.version.starts_with("ClamAV ")
                    && c.version.len() < 256
                    && c.version.is_ascii()
                    && (cfg!(feature = "loopback-lab")
                        || c.version
                            .split('/')
                            .nth(1)
                            .is_some_and(|v| v.parse::<u64>().is_ok_and(|n| n > 0))),
                "invalid clamd configuration"
            );
        }
        let mut unique = HashSet::new();
        let mut routes = Vec::new();
        for r in t.route {
            if matches!(r.class, Class::C | Class::D) {
                // In-process YARA never leaves the lab, even under preview isolation.
                ensure!(
                    rules.is_none()
                        || supervised(false)
                        || (cfg!(feature = "loopback-lab") && preview),
                    "supervised scanner required"
                );
                ensure!(
                    workers.is_none() || r.cache_entries == 0,
                    "worker verdicts cannot be cached"
                );
            }
            ensure!(
                hostname(&r.host)
                    && r.host == r.host.to_ascii_lowercase()
                    && r.port != 0
                    && unique.insert((r.host.clone(), r.port, r.protocol == Protocol::Connect)),
                "invalid or ambiguous route"
            );
            #[cfg(feature = "loopback-lab")]
            ensure!(
                r.host == "origin.test" && r.port >= 1024,
                "lab accepts only origin.test above port 1023"
            );
            ensure!(
                r.inspect.is_none() || r.protocol == Protocol::Connect,
                "TLS requires CONNECT"
            );
            ensure!(
                r.protocol != Protocol::Connect
                    || matches!(r.class, Class::A | Class::E)
                    || r.inspect.is_some(),
                "mandatory CONNECT inspection requires TLS"
            );
            ensure!(
                r.class != Class::C || rules.is_some(),
                "class C requires rules"
            );
            ensure!(
                r.class != Class::D || t.clam.is_some(),
                "class D requires clamd"
            );
            ensure!(
                r.cache_entries <= 4096 && (r.cache_entries == 0 || r.class == Class::C),
                "cache requires class C"
            );
            ensure!(
                !r.scan_unknown || matches!(r.class, Class::C | Class::D),
                "scan_unknown requires a full scan"
            );
            cache_capacity += r.cache_entries;
            ensure!(cache_capacity <= 65536, "snapshot cache limit exceeded");
            if let Some(n) = r.cache_max_bytes {
                ensure!(
                    r.cache_entries > 0 && (1..=l.body_bytes).contains(&n),
                    "invalid cache object size"
                );
            }
            let tls = r.inspect.map(|t| tls(&r.host, t)).transpose()?;
            routes.push(Route {
                host: r.host,
                port: r.port,
                protocol: r.protocol,
                class: r.class,
                tls,
                scan_unknown: r.scan_unknown,
                cache: (r.cache_entries > 0)
                    .then(|| Verdicts::new(r.cache_entries, r.cache_max_bytes.unwrap_or(1024))),
            });
        }
        let holds = routes
            .iter()
            .any(|r| matches!(r.class, Class::C | Class::D));
        let needs_av = routes.iter().any(|r| r.class == Class::D);
        // A supervised slot runs one object at a time.
        let fits = |av, n: usize| if supervised(av) { n == 1 } else { n >= 1 };
        let size = if let Some(r) = t.reserve {
            ensure!(
                r.within(&Reserve::global(l)),
                "tenant reservations exceed global limits"
            );
            ensure!(
                [r.connections, r.requests, r.dns].iter().all(|n| *n > 0)
                    && (r.handshakes > 0 || routes.iter().all(|r| r.tls.is_none()))
                    && (!holds || (r.buffered_bytes >= l.body_bytes && r.waiters > 0))
                    && (!holds || rules.is_none() || fits(false, r.yara))
                    && (!needs_av || fits(true, r.clam)),
                "reserve cannot serve one maximum object on every route"
            );
            r
        } else {
            Reserve::global(l)
        };
        if custody {
            ensure!(
                (!supervised(false) || size.yara == 1) && (!supervised(true) || size.clam == 1),
                "custody requires one reservation per configured engine"
            );
        }
        tenants.push(Tenant {
            quota: Arc::new(Quota::new(size)),
            name: t.name,
            digest,
            routes,
            rules,
            shared_clam: t
                .clam
                .filter(|_| !workers.as_ref().is_some_and(|w| w.has(true))),
            workers,
        });
    }
    Ok(Snapshot {
        retired: tokio::sync::watch::channel(false).0,
        listen: cfg.listen,
        isolation: cfg.isolation,
        reserved,
        limits: cfg.limits,
        tenants,
        version: format!("{:x}", Sha256::digest(raw.as_bytes())),
    })
}

fn decode(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(bytes)
}
impl Snapshot {
    pub fn select(&self, r: &Request<'_>) -> Result<(&Tenant, &Route)> {
        let digest: [u8; 32] = Sha256::digest(r.token.ok_or(Failure(407))?).into();
        let mut found = None;
        for t in &self.tenants {
            if bool::from(t.digest.ct_eq(&digest)) {
                found = Some(t);
            }
        }
        let t = found.ok_or(Failure(407))?;
        let proto = if r.method == "CONNECT" {
            Protocol::Connect
        } else {
            Protocol::Http
        };
        let route = t
            .routes
            .iter()
            .find(|p| p.protocol == proto && p.matches(r.host, r.port))
            .ok_or(Failure(403))?;
        if route.class == Class::E {
            return Err(Failure(403));
        }
        Ok((t, route))
    }
}
impl Route {
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.port == port && self.host.eq_ignore_ascii_case(host)
    }
}

fn public(ip: IpAddr) -> bool {
    use ipnet::IpNet;
    use std::sync::LazyLock;
    static DENY: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
        [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.88.99.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/3",
            "168.63.129.16/32",
            "2001::/23",
            "2001:db8::/32",
            "2002::/16",
            "3fff::/20",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect()
    });
    if let IpAddr::V6(v) = ip
        && v.segments()[0] & 0xe000 != 0x2000
    {
        return false;
    }
    !DENY.iter().any(|n| n.contains(&ip))
}
fn checked_addresses(addrs: impl Iterator<Item = SocketAddr>) -> Result<SocketAddr> {
    let mut first = None;
    for (i, addr) in addrs.enumerate() {
        if i >= 32 || !public(addr.ip()) {
            return Err(Failure(403));
        }
        first.get_or_insert(addr);
    }
    first.ok_or(Failure(502))
}

fn resolve(host: &str, port: u16) -> Result<SocketAddr> {
    if cfg!(feature = "loopback-lab") {
        if host != "origin.test" || port < 1024 {
            return Err(Failure(403));
        }
        return Ok(([127, 0, 0, 1], port).into());
    }
    checked_addresses((format!("{host}."), port).to_socket_addrs()?)
}
/// The lookup keeps its permits even if the caller gives up on it.
pub async fn dial(route: &Route, permit: Permits) -> Result<TcpStream> {
    let (host, port) = (route.host.clone(), route.port);
    let addr = timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            resolve(&host, port)
        }),
    )
    .await
    .map_err(|_| Failure(504))?
    .map_err(|_| Failure(502))??;
    let s = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .map_err(|_| Failure(504))??;
    s.set_nodelay(true)?;
    Ok(s)
}

#[cfg(test)]
impl Tenant {
    pub fn fixture(name: &str, quota: Quota) -> Self {
        Self {
            name: name.into(),
            digest: Sha256::digest(name).into(),
            routes: vec![],
            rules: None,
            workers: None,
            shared_clam: None,
            quota: Arc::new(quota),
        }
    }
}
#[cfg(test)]
impl Snapshot {
    pub fn fixture(tenants: Vec<Tenant>, limits: Limits, isolation: Isolation) -> Self {
        Self {
            listen: ([127, 0, 0, 1], 0).into(),
            isolation,
            reserved: true,
            limits,
            tenants,
            version: String::new(),
            retired: tokio::sync::watch::channel(false).0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    #[test]
    fn mixed_dns_answers_fail_closed() {
        let good = "8.8.8.8:443".parse().unwrap();
        let bad = "127.0.0.1:443".parse().unwrap();
        for addrs in [[good, bad], [bad, good]] {
            assert_eq!(checked_addresses(addrs.into_iter()), Err(Failure(403)));
        }
        assert_eq!(checked_addresses([good].into_iter()), Ok(good));
    }
    #[test]
    fn special_addresses_are_denied() {
        for s in [
            "::1",
            "::ffff:8.8.8.8",
            "64:ff9b::1",
            "fd00:ec2::254",
            "169.254.169.254",
            "100.100.100.200",
            "127.0.0.1",
            "168.63.129.16",
            "2002:7f00:1::",
            "192.0.2.1",
            "::",
            "fe80::1",
        ] {
            assert!(!public(s.parse().unwrap()), "{s}");
        }
        assert!(public("8.8.8.8".parse().unwrap()));
        assert!(public("2606:4700:4700::1111".parse().unwrap()));
    }
    proptest! {
        #[test]
        fn private_ranges_are_closed(a: u8, b: u8, c: u8) {
            for v in [[10,a,b,c],[127,a,b,c],[172,16+(a%16),b,c],[192,168,b,c],[169,254,b,c],[100,64+a%64,b,c]] {
                prop_assert!(!public(IpAddr::from(v)));
            }
        }
        #[test]
        fn no_suffix_or_port_confusion(prefix in "[a-z]{1,20}", port in 1u16..443) {
            let r=Route{host:"origin.test".into(),port:443,protocol:Protocol::Connect,class:Class::A,tls:None,cache:None,scan_unknown:false};
            let other = format!("{prefix}origin.test"); prop_assert!(!r.matches(&other,443));
            prop_assert!(!r.matches("origin.test",port));
            prop_assert!(r.matches("ORIGIN.test",443));
        }
    }
}
