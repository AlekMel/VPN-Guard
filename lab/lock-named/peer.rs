// SPDX-License-Identifier: GPL-3.0-only
// Only in the isolated server test.
pub(super) fn record(req: &Request) {
    let kind = match req {
        Request::Status => "Status",
        Request::LockState(_) => "LockState",
        Request::Save(..) => "Save",
        Request::Block(..) => "Block",
        _ => panic!("unexpected command"),
    };
    writeln!(
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("traffic")
            .unwrap(),
        "{kind}"
    )
    .unwrap();
    if let Request::Block(rev, action, path) = req {
        assert_eq!(path, r"c:\program files\example\deleted.exe");
        writeln!(
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("commands")
                .unwrap(),
            "{rev} {action:?}"
        )
        .unwrap();
        if *action == Barrier::Remove && Path::new("after").exists() {
            fs::rename("after", "pending-drop").unwrap();
        }
    }
}
pub(super) fn before(pipe: &Handle) {
    if Path::new("before").exists() {
        fs::rename("before", "offline").unwrap();
        // SAFETY: user mode. Borrowed private server handle, no outstanding IO.
        assert_ne!(unsafe { DisconnectNamedPipe(pipe.0) }, 0);
    }
}
pub(super) fn lost(bytes: &[u8]) -> bool {
    if Path::new("pending-drop").exists() {
        assert_eq!(response(bytes).unwrap().revision, 3);
        fs::rename("pending-drop", "offline").unwrap();
    }
    Path::new("offline").exists()
}
