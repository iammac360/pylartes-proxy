//! The normal build must reject before dialing. Never contact a public origin here.
#![cfg(not(feature = "loopback-lab"))]
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn normal_build_checks_example_and_denies_untrusted_requests() {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    let token = format!("{:x}", Sha256::digest(seed));
    let config = include_str!("../config.example.toml")
        .replace(
            "REPLACE_WITH_SHA256",
            &format!("{:x}", Sha256::digest(token.as_bytes())),
        )
        .replace("127.0.0.1:8080", "127.0.0.1:0");
    let path = std::env::temp_dir().join(format!("pylartes-example-{}.toml", std::process::id()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(config.as_bytes()).unwrap();
    let launch = || {
        Process(
            Command::new(env!("CARGO_BIN_EXE_pylartes"))
                .arg(&path)
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    };
    let mut server = launch();
    let mut ready = String::new();
    let mut stderr = BufReader::new(server.0.stderr.take().unwrap());
    stderr.read_line(&mut ready).unwrap();
    assert!(ready.contains("lab=false"), "{ready}");
    let addr = ready
        .split_whitespace()
        .nth(1)
        .unwrap()
        .strip_prefix("listen=")
        .unwrap();
    let auth = format!("Proxy-Authorization: Bearer {token}\r\n");
    for (host, header, expected) in [
        ("example.com", "", 407),
        ("other.test", auth.as_str(), 403),
        ("169.254.169.254", auth.as_str(), 400),
    ] {
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(
            client,
            "GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n{header}\r\n"
        )
        .unwrap();
        let mut status = String::new();
        BufReader::new(client).read_line(&mut status).unwrap();
        assert!(
            status.starts_with(&format!("HTTP/1.1 {expected} ")),
            "{status}"
        );
    }
    drop(server);
    let shared = config.replace(
        "[[tenant.rule]]",
        "clam = { socket = \"/x\", version = \"ClamAV 1/1/x\" }\n[[tenant.rule]]",
    );
    let class_c = config.replacen("class = \"A\"", "class = \"C\"", 1);
    let preview = |c: &str| c.replace("isolation = \"required\"", "isolation = \"preview\"");
    for (candidate, reason) in [
        (class_c.clone(), "supervised scanner required"),
        // Preview admits only the shared daemon, never in-process YARA.
        (preview(&class_c), "supervised scanner required"),
        (shared.clone(), "shared scanner socket"),
        (preview(&shared), "isolation=Preview"),
    ] {
        fs::write(&path, candidate).unwrap();
        let mut launched = launch();
        let mut diagnostic = String::new();
        BufReader::new(launched.0.stderr.take().unwrap())
            .read_line(&mut diagnostic)
            .unwrap();
        assert!(diagnostic.contains(reason), "{reason}: {diagnostic}");
    }
    file.set_permissions(fs::Permissions::from_mode(0o640))
        .unwrap();
    let mut denied = launch();
    let mut message = String::new();
    BufReader::new(denied.0.stderr.take().unwrap())
        .read_line(&mut message)
        .unwrap();
    fs::remove_file(path).unwrap();
    assert!(message.contains("owner-only"), "{message}");
}
