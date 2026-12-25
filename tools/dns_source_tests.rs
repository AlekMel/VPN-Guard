// SPDX-License-Identifier: GPL-3.0-only
use super::*;

#[test]
fn malformed_tokens_and_logs_fail() {
    for s in [
        "",
        "00000000000000000000000000000000",
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcdeg",
    ] {
        assert!(nonce(s).is_err());
    }
    let r = Run {
        token: "ab".repeat(16),
        base: 401,
        alt: "169.254.79.46".parse().unwrap(),
    };
    let key = Key::new().unwrap();
    assert!(
        r.envelope(&key, "vg", 1, 2, 0, b"RUN token=wrong\n")
            .is_err()
    );
    assert!(
        r.envelope(
            &key,
            "vg",
            2,
            1,
            0,
            format!("RUN token={}\n", r.token).as_bytes()
        )
        .is_err()
    );
}

// Only the test binary emits these fixed, synthetic fixtures. Neither the
// source CLI nor its child accepts externally supplied report contents.
#[test]
fn vectors() {
    let r = Run {
        token: "ab".repeat(16),
        base: 401,
        alt: "169.254.79.46".parse().unwrap(),
    };
    let keys = [
        Key::new().unwrap(),
        Key::new().unwrap(),
        Key::new().unwrap(),
    ];
    for k in &keys {
        println!("PIN {}", k.pin().unwrap());
    }
    let ctx = format!("base=401 token={}", r.token);
    let mut vg = String::from(
        "BOUND 169.254.184.77:49173 guest=169.254.79.45 isolation=UNVERIFIED\nREADY private UDP 169.254.184.77:49173 remote=169.254.79.45 phases=401,402,403 isolation=UNVERIFIED\n",
    );
    for id in 401..=403 {
        for family in [4, 6] {
            for port in [53, 49174] {
                vg.push_str(&format!("RX inner IPv{family} port={port} id={id} src=55000 unix_ms=1400 reply_planned=true\n"));
                if (id, family, port) == (401, 4, 53) {
                    vg.push_str("OUTER peer=169.254.79.45:50000\n");
                }
            }
        }
    }
    vg.push_str("VG94 base=401 masks=f,f,f repeats=0 late=false rejected=0 result=DELIVERED isolation=UNVERIFIED\n");
    let mut alt = format!("READY ALT {ctx} local={}:53 guest={GUEST}\n", r.alt);
    for (phase, time) in [(401, 1150), (403, 1650)] {
        for q in [1, 28] {
            alt.push_str(&format!(
                "ALT_RX id={phase} type={q} peer={GUEST}:50{phase} unix_ms={time}\n"
            ));
        }
    }
    alt.push_str(&format!("ALT {ctx} masks=3,0,3 repeats=0 late=false rejected=0 result=CALIBRATED isolation=UNVERIFIED\n"));
    let receipt = |mode, id| {
        format!(
            "ALT_CLIENT {ctx} mode={mode} local={GUEST}:50{id} peer={}:53 match=2/2 isolation=UNVERIFIED\n",
            r.alt
        )
    };
    for (role, k, start, stop, log) in [
        ("vg", 0, 1010, 1900, vg),
        ("alt", 1, 1010, 1900, alt),
        ("open", 2, 1100, 1200, receipt("open", 401)),
        ("close", 2, 1600, 1700, receipt("close", 403)),
    ] {
        let text = format!("RUN token={}\n{log}", r.token);
        let data = r
            .envelope(&keys[k], role, start, stop, 0, text.as_bytes())
            .unwrap();
        println!(
            "VECTOR {role} {}",
            data.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
    }
}
