#![no_main]
#[allow(dead_code)]
#[path = "../../src/http.rs"]
mod http;
use libfuzzer_sys::fuzz_target;

fn check(data: &[u8]) {
    let mut out = Vec::new();
    for form in [http::Form::Proxy, http::Form::Inner] {
        if let Ok(req) = http::request(data, form, &mut out) {
            assert!(req.port != 0 && http::hostname(req.host));
            if req.method != "CONNECT" {
                let mut headers = [httparse::EMPTY_HEADER; 66];
                let mut parsed = httparse::Request::new(&mut headers);
                assert_eq!(
                    parsed.parse(&out),
                    Ok(httparse::Status::Complete(out.len()))
                );
                assert_eq!(parsed.path, Some(req.path));
                assert!(
                    !parsed
                        .headers
                        .iter()
                        .any(|h| h.name.eq_ignore_ascii_case("proxy-authorization")
                            || h.name.eq_ignore_ascii_case("transfer-encoding"))
                );
            }
        }
    }
    for head in [true, false] {
        if let Ok(res) = http::response(data, head, false, &mut out) {
            assert!(!head || res.body.length == 0);
            assert!(out.ends_with(b"\r\n\r\n"));
            let mut headers = [httparse::EMPTY_HEADER; 66];
            let mut parsed = httparse::Response::new(&mut headers);
            assert_eq!(
                parsed.parse(&out),
                Ok(httparse::Status::Complete(out.len()))
            );
            assert_eq!(parsed.code, Some(res.status));
            assert!(
                !parsed
                    .headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case("transfer-encoding"))
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    // Reach field validation even when mutations destroy delimiters or the start line.
    if let Some((&mode, value)) = data.split_first() {
        let (start, end): (&[u8], &[u8]) = match mode % 5 {
            0 => (
                b"POST / HTTP/1.1\r\nHost: origin.test\r\nContent-Length: ",
                b"\r\n\r\n",
            ),
            1 => (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n", b"\r\n\r\n"),
            2 => (
                b"GET http://origin.test/",
                b" HTTP/1.1\r\nHost: origin.test\r\n\r\n",
            ),
            3 => (b"CONNECT ", b" HTTP/1.1\r\nHost: origin.test:443\r\n\r\n"),
            _ => (b"HTTP/1.1 ", b"\r\nContent-Length: 1\r\n\r\n"),
        };
        check(&[start, value, end].concat());
    }
});
