# SPDX-License-Identifier: GPL-3.0-only
"""Isolated Windows GUI + runtime test executable. No system pipe or BFE."""
from collections import Counter
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def read(path):
    return path.read_text(encoding="utf-8")


def server(src, version):
    named.prepare(src, version)
    win = src / "windows.rs"
    peer = src / "named.rs"
    storage = src / "windows/storage.rs"
    barrier = src / "windows/barrier.rs"
    fake = src / "windows/barrier_recovery_tests.rs"
    with fake.open("a", encoding="utf-8") as file:
        file.write("\n" + read(HERE / "fake.rs"))
    edit(barrier, "mod recovery_tests;", "pub(super) mod recovery_tests;")
    edit(barrier, between(read(barrier), "    let mut engine = Engine::open().map_err(|_| Error::Inventory)?;\n    application(", "\n}\nfn application"),
         "    recovery_tests::run(req,j,fence,check)")
    edit(barrier, "execute_scope(Barrier::CheckEmpty, Scope::EmptyApplicationCheck)",
         "recovery_tests::empty()")
    body(storage, "pub(super) fn commit(", """
        let bytes = j.encode();
        if Journal::decode(&bytes)? != *j { return Err(Error::Storage); }
        super::mixed::put("intent", &bytes)""")
    edit(storage, between(read(storage), "        let mut bytes = [0u8; 16];\n        let mut len = 16u32;",
                          "        let rev = u64::from_le_bytes"), """
        let bytes = if std::path::Path::new("retired").try_exists().map_err(|_|Error::Storage)? {
            super::mixed::get("retired")?
        } else { return Ok(0) };
        if bytes.len()!=16 {return Err(Error::Storage)}
        let len=bytes.len();
        let rc=0;
""")
    edit(storage, between(read(storage), "        // SAFETY: user mode. Owned key and live input buffers during synchronous calls.",
                          " || self.retired()? != revision"),
         '        if super::mixed::put("retired", &bytes).is_err()')
    edit(peer, "let _ = client_pid();", 'let _ = client_pid(); put("intent",&barrier::recovery_tests::seed()).unwrap();')
    edit(peer, "mode: AccessMode::Journal,", "mode: AccessMode::Single,")
    edit(peer, "[4; 32]", "[7; 32]")
    with peer.open("a", encoding="utf-8") as file:
        file.write("\n" + read(HERE / "peer.rs"))
    edit(win, "if !mixed::drop_reply(&result)", "if !mixed::lost(&result)")
    edit(win, "let mut journal = self.store.load()?;", "mixed::record(&req); let mut journal = self.store.load()?;")
    edit(win, "    live_pipe(pipe)\n}", "    mixed::before(pipe); live_pipe(pipe)\n}")
    edit(win, "&& scm::service_token(),", "&& mixed::service_role(),")
    edit(win, "if !scm::service_token() {", "if !mixed::service_role() {")
    edit(win, "let (who, admin) = caller(&self.pipe)?;", """let (who, admin) = caller(&self.pipe)?;
        if !matches!(Request::decode(&bytes)?, Request::Status | Request::LockState(_) |
                     Request::Block(..) | Request::Save(..)) { return Err(Error::Access); }""")


def client(root, dest):
    window.client(root, dest)
    win = dest / "crates/guard-runtime/src/windows.rs"
    endpoint = read(win)
    ui = dest / "crates/guard-ui/src"
    peer = read(ui / "profile_dns_cycle.rs")
    check.prepare(root, dest)
    win.write_text(endpoint, encoding="utf-8")
    edit(ui / "ui.rs", "use lock_window::request;", "use guard_runtime::request;")
    edit(ui / "lock_recovery.rs", "lock_window::inventory(", "guard_runtime::installed_lock(")
    edit(ui / "pending.rs", "if tx.send(result).is_err() { super::lock_window::retired(); }",
         "let _ = tx.send(result);")
    module = ui / "lock_window.rs"
    helpers = between(read(module), "thread_local!", "pub(super) fn run(")
    process = between(peer, "fn flag(", "pub(super) fn dispatch(") + peer[peer.index("struct Peer("):]
    module.write_text(read(HERE / "client.rs") + helpers + process, encoding="utf-8")


def test(root, tmp):
    dest = tmp / "build"
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1",
               CARGO_INCREMENTAL="0", CARGO_PROFILE_TEST_DEBUG="0", CARGO_PROFILE_DEV_DEBUG="0",
               CARGO_TARGET_DIR=str(tmp / "target"), TEST_PIPE_ID=secrets.token_hex(16))
    for name in ("VG_OVERVIEW_SESSION", "VG_OVERVIEW_DRAFT", "TEST_CLIENT"):
        env.pop(name, None)
    env["VG_WINDOW_PEER"] = str(build(root, dest, 9, env, server))
    client(root, dest)
    subprocess.run(["cargo", "test", "--offline", "--locked", "-p", "guard-ui",
                    "--lib", "--", "--exact", "ui::overview_tests::overview_wizard",
                    "--ignored", "--nocapture"], cwd=dest, env=env, check=True, timeout=300)
    work, = (dest / "crates/guard-ui").glob("overview-*")
    for item in ["commands", "writes", "fresh.bmp", "unknown.bmp"]:
        if not (work / item).stat().st_size:
            raise RuntimeError(item)
    import shutil
    for name in ("overview", "apps", "fresh", "unknown"):
        shutil.copyfile(work / (name + ".bmp"), HERE / f"{tmp.name}-{name}.bmp")
    counts = Counter(read(work / "traffic").splitlines())
    if counts["Block"] != 5 or counts["Save"] != 1 or not counts["LockState"] or not counts["Status"]:
        raise RuntimeError(counts)
    print("PASS", counts, read(work / "commands"), read(work / "writes"), sep="\n")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.platform != "win32" or not __debug__:
        raise SystemExit("Windows: python -B lab/lab/lock-named/test.py SOURCE")
    root = Path(sys.argv[1]).resolve()
    sys.path[:0] = [str(root / "lab/dns-mixed"), str(root / "lab/lock-window")]
    import named
    import window
    import check
    from run import edit, body, build
    from window import between
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        test(root, Path(tmp))
