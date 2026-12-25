// SPDX-License-Identifier: GPL-3.0-only
use guard_config::{ErrorKind::*, diff, parse};
const BASE: &str = include_str!("../../../examples/policy.example.toml");

#[test]
fn invalid_cases() {
    for (fixture, kind, path) in [
        (
            include_str!("fixtures/unknown.txt"),
            SchemaError,
            "vpn.unknown",
        ),
        (
            include_str!("fixtures/duplicate.txt"),
            Conflict,
            "apps[1].id",
        ),
        (
            include_str!("fixtures/wildcard.txt"),
            SchemaError,
            "apps[0].image",
        ),
        (
            include_str!("fixtures/bootstrap.txt"),
            Unsupported,
            "vpn.bootstrap_dns",
        ),
        (
            include_str!("fixtures/classes.txt"),
            Conflict,
            "apps[1].action",
        ),
        (
            include_str!("fixtures/address.txt"),
            SchemaError,
            "vpn.endpoints[0].address",
        ),
        (
            include_str!("fixtures/version.txt"),
            Unsupported,
            "schema_version",
        ),
        (
            include_str!("fixtures/reference.txt"),
            SchemaError,
            "apps[0].interfaces",
        ),
    ] {
        let (from, to) = fixture.trim_end().split_once(" => ").unwrap();
        let text = if from == "APP" {
            format!(
                "{}\n[[apps]]{}",
                BASE,
                BASE.split("[[apps]]")
                    .nth(1)
                    .unwrap()
                    .replace("yandex-main", to)
                    .replace("\"direct\"", "\"block\"")
            )
        } else {
            BASE.replacen(from, to, 1)
        };
        let err = parse(text.as_bytes()).unwrap_err();
        assert_eq!((err.kind, err.path.as_str()), (kind, path));
    }
}

#[test]
fn template_is_not_authority() {
    let draft = parse(BASE.as_bytes()).unwrap();
    assert_eq!(draft.validate(0).unwrap_err().kind, UnresolvedEnrollment);
    assert_eq!(draft.validate(1).unwrap_err().kind, RevisionMismatch);
    assert!(!diff(&draft, &draft).missing.is_empty());
}

#[test]
fn priority_and_order() {
    let extra = "\n[[interfaces]]\nid='second'\ndevice='dev2'\nnetwork='net2'\n";
    let a = BASE.replace("[\"wifi-main\"]", "['second', 'wifi-main']") + extra;
    let b = a
        .replace("['second', 'wifi-main']", "['wifi-main','second']")
        .replace("revision = 1", "revision = 2");
    let old = parse(a.as_bytes()).unwrap();
    let new = parse(b.as_bytes()).unwrap();
    let d = diff(&old, &new);
    assert_eq!(d, diff(&old, &new));
    assert_eq!(d.expected_revision, 1);
    assert!(d.apps[0].revoke && d.apps[0].restart);
    assert_ne!(old.canonical(), new.canonical());
    let c = a
        .replace("revision = 1\n", "")
        .replace("schema_version", "revision=1\nschema_version");
    assert_eq!(old.canonical(), parse(c.as_bytes()).unwrap().canonical());
}

#[test]
fn limits_and_types() {
    for (field, val) in [
        ("port = 443", "port=0"),
        ("port = 443", "port='443'"),
        ("revision = 1", "revision=01"),
        ("false", "true"),
        ("192.0.2.10", "192.0.2.10/32"),
        ("192.0.2.10", "127.0.0.1"),
        ("independent", "inherit"),
        ("[\"wifi-main\"]", "[]"),
        ("revision = 1", "revision=2\nrevision=3"),
        ("browser.exe", "..\\x.exe"),
    ] {
        assert!(parse(BASE.replace(field, val).as_bytes()).is_err(), "{val}");
    }
    assert!(parse(&[0; 65537]).is_err());
    assert!(parse(&[255]).is_err());
    assert!(parse((BASE.to_string() + &"\n[[apps]]\n".repeat(128)).as_bytes()).is_err());
}

#[test]
fn preview_reports_dns_transport_and_link_changes() {
    let old = parse(BASE.as_bytes()).unwrap();
    let next = BASE
        .replace("direct-doh", "alternate")
        .replace("443", "8443")
        .replace("physical-wifi", "new-link")
        .replace("revision = 1", "revision = 2");
    let new = parse(next.as_bytes()).unwrap();
    let d = diff(&old, &new);
    assert!(d.transport_changed && d.link_changed && d.apps[0].dns_changed && d.apps[0].revoke);
    assert_eq!(d.apps[0].new.as_deref(), Some("direct"));
}

#[test]
fn invalid_sets_and_cardinality() {
    for s in [
        BASE.replace("[\"wifi-main\"]", "['wifi-main','wifi-main']"),
        BASE.to_owned() + &"\n[[interfaces]]\n".repeat(32),
        BASE.to_owned() + &"\n[[vpn.endpoints]]\n".repeat(64),
        BASE.replace("192.0.2.10", "::ffff:127.0.0.1"),
        BASE.replace("192.0.2.10", "fe80::1"),
        BASE.replace("192.0.2.10", "10.0.0.1"),
        BASE.replace("port = 443", "port=65536"),
    ] {
        assert!(parse(s.as_bytes()).is_err())
    }
}

#[test]
fn two_interfaces_are_a_set_but_priority_is_not() {
    let first = BASE.replace("[\"wifi-main\"]", "['wifi-main','b']");
    let second = "\n[[interfaces]]\nid='b'\ndevice='dev2'\nnetwork='net2'\n";
    let x = parse((first.clone() + second).as_bytes()).unwrap();
    let y = parse(
        first
            .replace("[[interfaces]]", &format!("{second}[[interfaces]]"))
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(x.canonical(), y.canonical());
    let z = parse((first.replace("['wifi-main','b']", "['b','wifi-main']") + second).as_bytes())
        .unwrap();
    assert_ne!(x.canonical(), z.canonical());
}

#[test]
fn ambiguous_executable_names_are_not_identities() {
    for name in [
        "NUL.exe",
        "cOn.helper.exe",
        "aux .exe",
        "prn\\browser.exe",
        "COM1.exe",
        "lpt².exe",
        "CONOUT$.exe",
        ".exe",
    ] {
        let err = parse(BASE.replace("browser.exe", name).as_bytes()).unwrap_err();
        assert_eq!(
            (err.kind, err.path.as_str()),
            (SchemaError, "apps[0].image")
        );
    }
    for name in ["console.exe", "lpt10.exe", "component.exe"] {
        parse(BASE.replace("browser.exe", name).as_bytes()).unwrap();
    }
}

#[test]
fn enrolled_owners_and_digests_have_unambiguous_spelling() {
    let sid = |authority, tail: &str| format!("S-1-{authority}-{tail}");
    let policy = BASE.replace("enroll:owner", &sid(5, "21-1-2-3-1000"));
    parse(policy.as_bytes()).unwrap();
    for bad in [
        "owner".into(),
        "enroll:".into(),
        sid(5, "01"),
        sid(5, "0-"),
        sid(5, "4294967296"),
        sid(5, &"1-".repeat(15)) + "1",
    ] {
        let err = parse(BASE.replace("enroll:owner", &bad).as_bytes()).unwrap_err();
        assert_eq!(
            (err.kind, err.path.as_str()),
            (SchemaError, "apps[0].user_sid")
        );
    }
    let with_hash = |s: &str| parse(policy.replace("enroll:image-digest", s).as_bytes());
    assert_eq!(
        with_hash(&"0".repeat(64)).unwrap_err().path,
        "apps[0].sha256"
    );
    let a = with_hash(&"ab".repeat(32)).unwrap();
    let b = with_hash(&"AB".repeat(32)).unwrap();
    assert!(a.canonical().starts_with(b"VG-CAN-2"));
    assert_eq!(a.canonical(), b.canonical());
    assert!(!diff(&a, &b).apps[0].revoke);
}
