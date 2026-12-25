# SPDX-License-Identifier: GPL-3.0-only
"""Windows pipe regression. Only temporary copies are instrumented."""
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from run import HERE, build, edit, file_storage


def prepare(src, _):
    file_storage(src)
    win = src / "windows.rs"
    text = win.read_text(encoding="utf-8")
    assert "PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS" in text
    assert "FILE_FLAG_FIRST_PIPE_INSTANCE" in text
    assert text.count("GetNamedPipeServerProcessId(") == 1
    # Keep the actual Windows transport and dispatcher. Give the fixture its
    # own local name, single-user DACL and expected PID instead of SCM discovery.
    def replace_section(start, end, new):
        data = win.read_text(encoding="utf-8")
        i = data.index(start)
        edit(win, data[i:data.index(end, i)], new)

    replace_section("fn pipe_name(", "struct Handle(", r'''#[cfg(test)]
#[path = "named.rs"]
mod mixed;
fn pipe_name(console:Option<u32>)->Vec<u16>{
    assert!(console.is_none());
    let id=std::env::var("TEST_PIPE_ID").unwrap();
    assert!(id.len()==32 && id.bytes().all(|c|c.is_ascii_hexdigit()));
    wide(&format!(r"\\.\pipe\VGRegression-{id}"))
}
''')
    replace_section('        let acl = wide(', '        if ConvertStringSecurityDescriptor',
                    '        let acl = mixed::user_acl();\n')
    replace_section('fn scm_pid()', 'pub fn request(', '''fn scm_pid()->Result<u32>{
        Ok(mixed::EXPECTED.load(Ordering::Acquire))
    }
''')
    data = win.read_text(encoding="utf-8")
    i = data.index("    let expected = match console", data.index("fn send_frame_ready("))
    j = data.index("    profile_wire::client", i)
    connection = data[i:j]
    edit(win, connection, '    let h = open_test_channel(console)?;\n')
    edit(win, "struct Server {", "fn open_test_channel(console:Option<u32>)->Result<Handle>{\n"
         + connection + "    Ok(h)\n}\nstruct Server {")
    # Keep the nonblocking connect, synchronous exchange and disconnect loop.
    replace_section("        let _watch = watch::Watch::start();", "            // SAFETY: user mode. Single owner polls",
                    '''        let mut decisions=enrollment::Session::new();
        let mut monitor=Tracker::default();
        let started=Instant::now();
        while mixed::running(started) {
''')
    edit(win, "let _ = write(&self.pipe, &result);",
         "if !mixed::drop_reply(&result) { let _ = write(&self.pipe, &result); }")
    edit(win, 'self.readonly || !scm::service_token()', 'self.readonly || !mixed::service_role()')
    edit(win, 'Ok((user(&token)?, admin != 0))', 'mixed::role(pipe,user(&token)?)')
    assert "VpnGuard.Control" not in win.read_text(encoding="utf-8")
    fixture = (HERE / "mixed.rs").read_text(encoding="utf-8")
    helpers = fixture[fixture.index("pub(super) fn get("):fixture.index("struct Pipe")]
    (src / "named.rs").write_text((HERE / "named.rs").read_text(encoding="utf-8") + helpers,
                                  encoding="utf-8")


def main():
    if len(sys.argv) != 2 or sys.platform != "win32":
        raise SystemExit("Windows: named.py PATCHED_SOURCE")
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        root = Path(tmp)
        env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(root / "target"),
                   CARGO_INCREMENTAL="0", CARGO_PROFILE_TEST_DEBUG="0")
        exe = build(Path(sys.argv[1]).resolve(), root / "build", 9, env, prepare)
        for name in ("interrupt", "commit"):
            work = root / name
            work.mkdir()
            subprocess.run([exe, "--exact", f"windows::mixed::{name}", "--nocapture"],
                           cwd=work, env=dict(env, TEST_PIPE_ID=secrets.token_hex(16)),
                           check=True, timeout=50)


if __name__ == "__main__":
    main()
