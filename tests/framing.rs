//! Replay the same wire corpus in stable CI and the instrumented fuzzer.
#[allow(dead_code)]
#[path = "../src/http.rs"]
mod http;
use http::{Form, request, response};
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, BufReader};

#[test]
fn restricted_grammar_regressions() {
    for bad in [
        "/%",
        "/%a",
        "/%GG",
        "/path|test",
        "/\u{7f}",
        "/{}",
        "/a#x",
        "//second.test/",
    ] {
        let msg = format!("GET http://origin.test{bad} HTTP/1.1\r\nHost: origin.test\r\n\r\n");
        assert!(request(msg.as_bytes(), Form::Proxy, &mut vec![]).is_err());
    }
    for bad in [
        "Content_Length: 0",
        "Transfer_Encoding: chunked",
        "Proxy_Authorization: value",
        "Trailer: X",
        "Host: origin.test",
        "Proxy-Connection: close\r\nProxy-Connection: keep-alive",
    ] {
        let msg = format!("GET /ok HTTP/1.1\r\nHost: origin.test\r\n{bad}\r\n\r\n");
        assert!(request(msg.as_bytes(), Form::Inner, &mut vec![]).is_err());
    }
    for raw in [
        "\nGET / HTTP/1.1\r\nHost: origin.test\r\n\r\n",
        "CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\nContent-Length: 0\r\n\r\n",
    ] {
        for form in [Form::Proxy, Form::Inner] {
            assert!(request(raw.as_bytes(), form, &mut vec![]).is_err());
        }
    }
    for bad in [
        "205 Reset\r\nContent-Length: 3",
        "204 OK\r\nContent-Length: 0",
        "101 Switch",
        "200\r\nContent-Length: 0",
        "103 Early Hints",
    ] {
        assert!(
            response(
                format!("HTTP/1.1 {bad}\r\n\r\n").as_bytes(),
                false,
                false,
                &mut vec![]
            )
            .is_err()
        );
    }
    for ok in [
        "204 OK",
        "205 Reset\r\nContent-Length: 0",
        "304 Same\r\nContent-Length: 44",
    ] {
        let raw = format!("HTTP/1.1 {ok}\r\n\r\n");
        let res = response(raw.as_bytes(), false, false, &mut vec![]).unwrap();
        assert!(res.close && res.body.length == 0);
    }
}

#[tokio::test]
async fn read_ahead_is_exact_at_every_split() {
    let head =
        b"POST http://origin.test/a HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 3\r\n\r\n";
    let tail = b"abcGET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\r\n";
    let raw = [head.as_slice(), tail].concat();
    for width in 1..=raw.len() {
        let mut r = BufReader::with_capacity(width, raw.as_slice());
        let mut buf = vec![];
        assert!(http::read_head(&mut r, &mut buf).await.unwrap());
        assert_eq!(buf, head);
        assert_eq!(
            request(&buf, Form::Proxy, &mut vec![]).unwrap().body.length,
            3
        );
        buf.clear();
        r.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, tail);
    }
    for cut in 1..head.len() {
        let mut partial = &head[..cut];
        assert!(http::read_head(&mut partial, &mut vec![]).await.is_err());
    }
    let raw = vec![b'x'; http::MAX_HEAD + 1];
    assert_eq!(
        http::read_head(&mut raw.as_slice(), &mut vec![]).await,
        Err(http::Failure(431))
    );
}
#[test]
fn replay_corpus() {
    for path in std::fs::read_dir("fuzz/seeds").unwrap() {
        let entry = path.unwrap();
        let raw = std::fs::read(entry.path()).unwrap();
        let mut wire = Vec::new();
        let accepted = request(&raw, Form::Proxy, &mut wire).is_ok()
            || request(&raw, Form::Inner, &mut wire).is_ok()
            || response(&raw, false, false, &mut wire).is_ok();
        assert_eq!(
            accepted,
            !entry.file_name().to_string_lossy().starts_with("reject-"),
            "{:?}",
            entry.path()
        );
    }
}
proptest! {
    #[test]
    fn exact_length_and_hop_fields(n in 0usize..8388609, path in "[a-zA-Z0-9/_-]{0,40}") {
        let msg=format!("POST http://origin.test/p{path} HTTP/1.1\r\nHost: origin.test\r\nContent-Length: {n}\r\nProxy-Authorization: Bearer {}\r\nConnection: keep-alive\r\n\r\n","a".repeat(40));
        let mut out=vec![];
        let req=request(msg.as_bytes(),Form::Proxy,&mut out).unwrap();
        let parsed=request(&out,Form::Inner,&mut vec![]).unwrap();
        prop_assert!(parsed.token.is_none());
        prop_assert_eq!(parsed.path,req.path);
        prop_assert_eq!(parsed.body.length,n);
    }
}
