// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{fs, thread};

const A: &str = r"c:\program files\example\deleted.exe";
const B: &str = r"c:\program files\example\other.exe";
const WAIT: Duration = Duration::from_secs(4);
pub(super) fn target() -> Result<Option<u32>, Error> {
    Ok(None)
}

fn commands(want: &str) {
    assert_eq!(fs::read_to_string("commands").unwrap(), want);
}
pub(super) fn run(h: HWND, capture: impl Fn(HWND, &str)) {
    fs::write("elevated-fixture", []).unwrap();
    let peer = Peer::start();
    let install = |rev| request(None, &Request::Block(rev, Barrier::Install, A.into())).unwrap();
    let delayed = Request::Block(3, Barrier::Remove, A.into());
    assert_eq!(install(3).revision, 3);
    select(A);
    click(h, 6);
    settle(h);
    state(Some(true));
    select(B);
    for mode in ["before", "after"] {
        fs::write(mode, []).unwrap();
        let msg = click(h, 46);
        assert_eq!(msg.len(), 2, "{msg:?}");
        assert!(msg[0].contains(A) && !msg[0].contains(B) && msg[0].contains("редакция 3"));
        assert!(msg[1].contains("Состояние запрета неизвестно"), "{msg:?}");
        settle(h);
        state(None);
        capture(h, "unknown.bmp");
        fs::rename("offline", mode.to_owned() + "-seen").unwrap();
        click(h, 10);
        settle(h);
        state(Some(mode == "before"));
        let msg = click(h, 45);
        assert_eq!(msg.len(), 1);
        if mode == "before" {
            assert!(msg[0].contains(A));
            commands("3 Install\n3 Remove\n");
            assert!(!Path::new("retired").exists());
        } else {
            assert!(msg[0].contains("Объекты Block отсутствуют"));
            commands("3 Install\n3 Remove\n3 Remove\n");
            assert_eq!(
                fs::read("retired").unwrap(),
                [3u64.to_le_bytes(), (!3u64).to_le_bytes()].concat()
            );
        }
        settle(h);
        state(Some(mode == "before"));
        eprintln!("{mode} unknown then present={}", mode == "before");
    }
    let policy = guard_runtime::Policy {
        rules: vec![guard_runtime::Rule {
            path: guard_driver_api::sha256(A.as_bytes()),
            image: [1; 32],
            file: 1,
            mode: 3,
        }],
        ..Default::default()
    };
    assert_eq!(
        request(None, &Request::Save(3, policy)).unwrap().revision,
        4
    );
    assert_eq!(install(4).revision, 4);
    assert_eq!(request(None, &delayed), Err(Error::Conflict));
    click(h, 10);
    settle(h);
    state(Some(true));
    let msg = click(h, 45);
    assert_eq!(msg.len(), 1);
    assert!(
        msg[0].contains(A) && msg[0].contains("редакция 4"),
        "{msg:?}"
    );
    settle(h);
    state(Some(true));
    capture(h, "fresh.bmp");
    for (page, name) in [(0, "overview.bmp"), (1, "apps.bmp")] {
        click(h, page);
        settle(h);
        state(Some(true));
        capture(h, name);
    }
    drop(peer);
    commands("3 Install\n3 Remove\n3 Remove\n4 Install\n3 Remove\n");
    assert_eq!(
        fs::read_to_string("writes").unwrap(),
        "intent\nretired\nintent\n"
    );
    eprintln!(
        "rev 4 intact, stale remove rejected, 2 installs, 2 UI removes + 1 explicit stale remove"
    );
}
