# SPDX-License-Identifier: GPL-3.0-only
"""Run the Win32 DNS wizard against an isolated named-pipe test process."""
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

import named
from run import HERE, build, edit


def server(src, version):
    named.prepare(src, version)
    peer = src / "named.rs"
    edit(peer, "let _ = client_pid();", """let _ = client_pid();
    put("intent", &approval::tests::fixture().0.encode()).unwrap();""")
    # Disconnect exactly after the successful DNS commit that the UI arms.
    edit(peer, 'b.starts_with(b"VGOR1")', 'b == b"DNA1"')


def between(text, begin, end):
    a = text.index(begin)
    return text[a:text.index(end, a)]


def client(root, dest):
    # Reuse build()'s small source tree. Restore the uninstrumented runtime
    # dependency, including its whole client, except for endpoint discovery.
    for crate in ("crates/guard-runtime", "crates/guard-ui", "lab/core-build"):
        base = root / crate
        src = base if crate.startswith("lab/") else base / "src"
        for path in [base / "Cargo.toml", *src.glob("*.rs" if src == base else "**/*.rs")]:
            out = dest / path.relative_to(root)
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, out)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(root / name, dest / name)

    win = dest / "crates/guard-runtime/src/windows.rs"
    text = win.read_text(encoding="utf-8")
    edit(win, between(text, "fn pipe_name(", "struct Handle("), r'''fn pipe_name(console:Option<u32>)->Vec<u16>{
    assert!(console.is_none());
    let id=env!("TEST_PIPE_ID");
    assert!(id.len()==32 && id.bytes().all(|c|c.is_ascii_hexdigit()));
    wide(&format!(r"\\.\pipe\VGRegression-{id}"))
}
''')
    edit(win, between(text, "fn scm_pid()", "pub fn request("), '''fn scm_pid()->Result<u32>{
    std::fs::read_to_string("peer.pid").map_err(|_|Error::Access)?
        .parse::<u32>().ok().filter(|id|*id!=0).ok_or(Error::Access)
}
''')
    if "VpnGuard.Control" in win.read_text(encoding="utf-8"):
        raise ValueError("unexpected machine pipe")
    # Only replace the test module, preserving real Machine and command().
    ui = dest / "crates/guard-ui/src/profile_dns_cycle.rs"
    cycle = ui.read_text(encoding="utf-8")
    fixture = (HERE / "named.rs").read_text(encoding="utf-8")
    peer = between(fixture, "struct Peer(", "fn handshake()")
    timer = between(cycle, 'unsafe extern "system" fn answer(', 'pub(super) fn dispatch(')
    ui.write_text((HERE / "window.rs").read_text(encoding="utf-8") + timer + peer,
                  encoding="utf-8")
    edit(ui, "std::env::current_exe().unwrap()", 'env!("VG_WINDOW_PEER")')
    edit(ui, '.args(["--exact", "windows::mixed::server", "--nocapture"])',
         '.creation_flags(0x08000000).stdin(Stdio::null()).stdout(Stdio::null())\n'
         '            .args(["--exact", "windows::mixed::server", "--nocapture"])')
    edit(ui, "EXPECTED.store(c.id(), Ordering::Release);",
         'fs::write("peer.pid", c.id().to_string()).unwrap();')


def main():
    if len(sys.argv) != 2 or sys.platform != "win32" or not __debug__:
        raise SystemExit("Windows: python -B lab/dns-mixed/window.py SOURCE")
    root = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        dest = Path(tmp) / "build"
        env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1",
                   CARGO_INCREMENTAL="0", CARGO_PROFILE_TEST_DEBUG="0",
                   CARGO_TARGET_DIR=str(Path(tmp) / "target"), TEST_PIPE_ID=secrets.token_hex(16))
        for name in ("VG_PROFILE_SHOT", "VG_DNS_CYCLE", "TEST_CLIENT"):
            env.pop(name, None)
        exe = build(root, dest, 9, env, server)
        client(root, dest)
        env["VG_WINDOW_PEER"] = str(exe)
        subprocess.run(["cargo", "test", "--offline", "--locked", "-p", "guard-ui",
                        "--lib", "--", "ui::tcp::capture::profile_dns_cycle",
                        "--ignored", "--exact", "--nocapture"],
                       cwd=dest, env=env, timeout=300, check=True)
        work, = (dest / "crates/guard-ui").glob("profile-shot-*")
        if (work / "writes").read_text().splitlines() != ["intent", "dns", "dns", "dns"]:
            raise RuntimeError("unexpected storage writes")
        shots = HERE / ("window-" + secrets.token_hex(6))
        shots.mkdir()
        for page in [22, 24, 25, 26, 27]:
            shutil.copyfile(work / f"page-{page}.bmp", shots / f"page-{page}.bmp")
        print("PASS named window, dropped revoke acknowledged by fresh review", shots)


if __name__ == "__main__":
    main()
