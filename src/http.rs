//! A restrictive HTTP/1.1 subset. Reject ambiguity before rebuilding either hop.
use std::io;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

pub const MAX_HEAD: usize = 16 * 1024;
const MAX_FIELDS: usize = 64;
pub type Result<T> = std::result::Result<T, Failure>;
#[derive(Debug, PartialEq, Eq)]
pub struct Failure(pub u16);
impl From<io::Error> for Failure {
    fn from(_: io::Error) -> Self {
        Self(502)
    }
}

pub async fn read_head<R: AsyncBufRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> Result<bool> {
    buf.clear();
    loop {
        let src = match r.fill_buf().await {
            // Peer closed between complete HTTP messages. A partial message still fails.
            Err(e)
                if buf.is_empty()
                    && matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ) =>
            {
                return Ok(false);
            }
            other => other?,
        };
        if src.is_empty() {
            return if buf.is_empty() {
                Ok(false)
            } else {
                Err(Failure(400))
            };
        }
        let newline = memchr::memchr(b'\n', src);
        let n = newline.map_or(src.len(), |i| i + 1);
        if buf.len() + n > MAX_HEAD {
            return Err(Failure(431));
        }
        buf.extend_from_slice(&src[..n]);
        r.consume(n);
        if newline.is_some() {
            if !buf.ends_with(b"\r\n") || buf.len() == 2 {
                return Err(Failure(400));
            }
            if buf.ends_with(b"\r\n\r\n") {
                return Ok(true);
            }
        }
    }
}

// Require a DNS name. Numeric forms and special answers also fail at resolution.
pub fn hostname(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.bytes().any(|c| c.is_ascii_alphabetic())
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Proxy,
    Inner,
}

pub struct Request<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub path: &'a str,
    pub token: Option<&'a [u8]>,
    pub body: Body<'a>,
    pub close: bool,
}
#[derive(Default)]
pub struct Body<'a> {
    pub length: usize,
    pub media: Option<&'a [u8]>,
    pub unsupported: bool,
}
pub struct Response<'a> {
    pub status: u16,
    pub body: Body<'a>,
    pub close: bool,
}

#[derive(Default)]
struct Fields<'a> {
    host: Option<&'a str>,
    token: Option<&'a [u8]>,
    length: Option<usize>,
    media: Option<&'a [u8]>,
    connection: Option<bool>,
    proxy_connection: Option<bool>,
    unsupported: bool,
}

fn once<T>(slot: &mut Option<T>, value: T) -> Result<()> {
    if slot.replace(value).is_some() {
        Err(Failure(400))
    } else {
        Ok(())
    }
}
fn ascii(bytes: &[u8]) -> Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| Failure(400))
}
fn number<T: std::str::FromStr>(bytes: &[u8]) -> Result<T> {
    if bytes.is_empty()
        || !bytes.iter().all(u8::is_ascii_digit)
        || (bytes.len() > 1 && bytes[0] == b'0')
    {
        return Err(Failure(400));
    }
    ascii(bytes)?.parse().map_err(|_| Failure(400))
}

fn fields<'a>(
    headers: &[httparse::Header<'a>],
    out: &mut Vec<u8>,
    request: bool,
) -> Result<Fields<'a>> {
    let mut f = Fields::default();
    for h in headers {
        // Some gateways collapse underscores into dashes. Do not let aliases
        // survive normalization as a second framing or credential field.
        if h.name.contains('_') {
            return Err(Failure(400));
        }
        let v = h.value;
        let is = |s: &str| h.name.eq_ignore_ascii_case(s);
        if is("host") {
            if !request {
                return Err(Failure(400));
            }
            once(&mut f.host, ascii(v)?)?;
        } else if is("proxy-authorization") {
            if !request {
                return Err(Failure(400));
            }
            let token = v.strip_prefix(b"Bearer ").ok_or(Failure(407))?;
            if !(32..=128).contains(&token.len())
                || !token
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(b))
            {
                return Err(Failure(407));
            }
            once(&mut f.token, token)?;
        } else if is("content-length") {
            once(&mut f.length, number(v)?)?;
        } else if is("transfer-encoding") || is("trailer") || is("upgrade") || is("expect") {
            return Err(Failure(400));
        } else if is("connection") || is("proxy-connection") {
            let close = v.eq_ignore_ascii_case(b"close");
            if !close && !v.eq_ignore_ascii_case(b"keep-alive") {
                return Err(Failure(400));
            }
            if is("connection") {
                once(&mut f.connection, close)?;
            } else {
                once(&mut f.proxy_connection, close)?;
            }
        } else if is("te")
            || is("keep-alive")
            || is("proxy-authenticate")
            || is("proxy-authentication-info")
            || is("x-pylartes-tenant")
            || is("x-aegis-tenant")
            || (request
                && (is("forwarded")
                    || is("x-forwarded-for")
                    || is("x-forwarded-host")
                    || is("x-forwarded-proto")))
        {
            continue;
        } else {
            if is("content-type") {
                once(&mut f.media, v)?;
            }
            if is("content-encoding")
                || is("content-transfer-encoding")
                || is("content-range")
                || is("range")
            {
                f.unsupported = true;
            }
            // Explicitly ask for identity representations to keep the framing contract simple.
            if request && is("accept-encoding") {
                continue;
            }
            out.extend_from_slice(h.name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v);
            out.extend_from_slice(b"\r\n");
        }
    }
    if f.proxy_connection == Some(true) {
        f.connection = Some(true);
    }
    Ok(f)
}

fn check_lines(data: &[u8]) -> Result<()> {
    if data.len() > MAX_HEAD
        || data.starts_with(b"\r")
        || data.starts_with(b"\n")
        || data.windows(2).any(|w| w == b"\n\n")
        || !data.ends_with(b"\r\n\r\n")
        || data.split(|b| *b == b'\n').any(|line| {
            !line.is_empty() && (!line.ends_with(b"\r") || line[..line.len() - 1].contains(&b'\r'))
        })
    {
        return Err(Failure(400));
    }
    Ok(())
}

// Reject illegal URI characters rather than changing how an origin sees them.
fn valid_target(target: &str) -> bool {
    let mut bytes = target.bytes();
    while let Some(c) = bytes.next() {
        if c == b'%' {
            for _ in 0..2 {
                if !bytes.next().is_some_and(|x| x.is_ascii_hexdigit()) {
                    return false;
                }
            }
        } else if !c.is_ascii_alphanumeric() && !b"-._~:/?@!$&'()*+,;=".contains(&c) {
            return false;
        }
    }
    true
}

pub fn request<'a>(data: &'a [u8], form: Form, out: &mut Vec<u8>) -> Result<Request<'a>> {
    check_lines(data)?;
    let mut headers = [httparse::EMPTY_HEADER; MAX_FIELDS];
    let mut r = httparse::Request::new(&mut headers);
    if r.parse(data) != Ok(httparse::Status::Complete(data.len())) || r.version != Some(1) {
        return Err(Failure(400));
    }
    let method = r.method.ok_or(Failure(400))?;
    let target = r.path.ok_or(Failure(400))?;
    if !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "CONNECT") || !valid_target(target) {
        return Err(Failure(400));
    }
    let connect = method == "CONNECT";
    let (authority, path) = match (form, connect) {
        (Form::Proxy, true) => (Some(target), ""),
        (Form::Proxy, false) => {
            let uri = target.strip_prefix("http://").ok_or(Failure(400))?;
            let i = uri.find('/').unwrap_or(uri.len());
            (
                Some(&uri[..i]),
                if i == uri.len() { "/" } else { &uri[i..] },
            )
        }
        (Form::Inner, false) if target.starts_with('/') => (None, target),
        _ => return Err(Failure(400)),
    };
    if path.starts_with("//") {
        return Err(Failure(400));
    }
    out.clear();
    if !connect {
        out.extend_from_slice(method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(path.as_bytes());
        out.extend_from_slice(b" HTTP/1.1\r\n");
    }
    let f = fields(r.headers, out, true)?;
    let hostport = f.host.ok_or(Failure(400))?;
    if authority.is_some_and(|a| !a.eq_ignore_ascii_case(hostport))
        || (form == Form::Inner && f.token.is_some())
    {
        return Err(Failure(400));
    }
    let (host, port) = match hostport.split_once(':') {
        Some((host, port)) => (host, number(port.as_bytes())?),
        None if !connect => (hostport, if form == Form::Proxy { 80 } else { 443 }),
        _ => return Err(Failure(400)),
    };
    if !hostname(host) || port == 0 {
        return Err(Failure(400));
    }
    match method {
        "POST" | "PUT" if f.length.is_none() => return Err(Failure(411)),
        "CONNECT" if f.length.is_some() => return Err(Failure(400)),
        "GET" | "HEAD" if f.length.unwrap_or(0) != 0 => return Err(Failure(400)),
        _ => {}
    }
    if !connect {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(hostport.as_bytes());
        out.extend_from_slice(b"\r\nAccept-Encoding: identity\r\n");
        finish(out, f.length, false);
    }
    Ok(Request {
        method,
        host,
        port,
        path,
        token: f.token,
        close: f.connection.unwrap_or(false),
        body: Body {
            length: f.length.unwrap_or(0),
            media: f.media,
            unsupported: f.unsupported,
        },
    })
}
fn finish(out: &mut Vec<u8>, length: Option<usize>, close: bool) {
    use std::io::Write;
    if let Some(n) = length {
        write!(out, "Content-Length: {n}\r\n").unwrap();
    }
    if close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

pub fn response<'a>(
    data: &'a [u8],
    head: bool,
    closing: bool,
    out: &mut Vec<u8>,
) -> Result<Response<'a>> {
    check_lines(data)?;
    let mut headers = [httparse::EMPTY_HEADER; MAX_FIELDS];
    let mut r = httparse::Response::new(&mut headers);
    if r.parse(data) != Ok(httparse::Status::Complete(data.len())) || r.version != Some(1) {
        return Err(Failure(502));
    }
    let status = r
        .code
        .filter(|c| (200..=599).contains(c) && *c != 407)
        .ok_or(Failure(502))?;
    out.clear();
    if data.get(12) != Some(&b' ') {
        return Err(Failure(502));
    }
    out.extend_from_slice(&data[..memchr::memchr(b'\n', data).ok_or(Failure(502))? + 1]);
    let f = fields(r.headers, out, false)?;
    if (status == 204 && f.length.is_some()) || (status == 205 && f.length != Some(0)) {
        return Err(Failure(502));
    }
    let length = if head || matches!(status, 204 | 304) {
        0
    } else {
        f.length.ok_or(Failure(502))?
    };
    // Do not reuse a connection when a bodyless response could mask extra data.
    let close =
        closing || head || matches!(status, 204 | 205 | 304) || f.connection.unwrap_or(false);
    finish(out, f.length, close);
    Ok(Response {
        status,
        close,
        body: Body {
            length,
            media: f.media,
            unsupported: f.unsupported || matches!(status, 206 | 304),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_ambiguous_framing() {
        for bad in [
            "Host: x.test",
            "Content-Length: 0\r\nContent-Length: 0",
            "Transfer-Encoding: chunked",
            "Connection: x",
            "X: y\nFoo: z",
            "Foo : bar",
            "Content-Length: +1",
            "Transfer-Encoding: identity\r\nContent-Length: 0",
            "X: a\r\n b",
            "Upgrade: websocket",
            "Content-Length: 1",
        ] {
            let raw = format!("GET http://x.test/ HTTP/1.1\r\nHost: x.test\r\n{bad}\r\n\r\n");
            assert!(
                request(raw.as_bytes(), Form::Proxy, &mut vec![]).is_err(),
                "{bad}"
            );
        }
    }
    #[test]
    fn authority_must_match() {
        for target in [
            "http://other.test/",
            "http://user@x.test/",
            "http://x.test//x",
            "/path",
            "https://x.test/",
        ] {
            let raw = format!("GET {target} HTTP/1.1\r\nHost: x.test\r\n\r\n");
            assert!(request(raw.as_bytes(), Form::Proxy, &mut vec![]).is_err());
        }
    }
    #[test]
    fn ambiguous_response_never_forwarded() {
        for h in [
            "",
            "Content-Length: 1\r\nContent-length: 1\r\n",
            "Transfer-Encoding: chunked\r\n",
        ] {
            let res = format!("HTTP/1.1 200 OK\r\n{h}\r\n");
            assert!(response(res.as_bytes(), false, false, &mut vec![]).is_err());
        }
    }
}
