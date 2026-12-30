//! Standalone comparison library. Not part of the Cargo workspace or proxy.
fn header(d: &[u8]) -> usize {
    if !(5..=8192).contains(&d.len()) || !d.ends_with(b"\r\n") {
        return 0;
    }
    let mut i = 0;
    while i < d.len() && d[i] != b':' {
        if !d[i].is_ascii_alphabetic() && d[i] != b'-' {
            return 0;
        }
        i += 1;
    }
    if i == 0 || i + 3 >= d.len() {
        return 0;
    }
    i += 1;
    while i < d.len() - 2 && d[i] == b' ' {
        i += 1;
    }
    let start = i;
    while i < d.len() - 2 {
        if !(32..=126).contains(&d[i]) {
            return 0;
        }
        i += 1;
    }
    i - start
}
fn host(d: &[u8]) -> bool {
    d.eq_ignore_ascii_case(b"origin.test")
}
fn policy(d: &[u8]) -> usize {
    if d.len() < 4 || !host(&d[3..]) {
        return 0;
    }
    match d[..3] {
        [1, 0, 80] => 1,
        [1 | 2, 1, 187] => 2,
        _ => 0,
    }
}
fn classify(d: &[u8]) -> usize {
    if d.starts_with(b"%PDF-") {
        1
    } else if d.starts_with(b"MZ") {
        2
    } else if d.starts_with(b"PK") {
        3
    } else {
        0
    }
}
fn prefilter(d: &[u8]) -> usize {
    d.windows(4)
        .position(|s| s == [0, 165, 90, 255])
        .map_or(0, |i| i + 1)
}

/// # Safety
/// The driver supplies a non-null, readable, immutable record for the whole call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kernel(kind: u64, ptr: *const u8, len: usize) -> u64 {
    // SAFETY: see the caller contract above. All records live in the driver.
    let d = unsafe { std::slice::from_raw_parts(ptr, len) };
    let result = match kind {
        0 => header(d),
        1 => usize::from(host(d)),
        2 => policy(d),
        3 => classify(d),
        4 => prefilter(d),
        _ => 0,
    };
    result as u64 + 1
}
