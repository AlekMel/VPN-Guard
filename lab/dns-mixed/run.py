# SPDX-License-Identifier: GPL-3.0-only
"""Cross-build regression. No edits to either source workspace."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def edit(path, old, new):
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise ValueError(f"{path}: unexpected fixture seam {old}")
    path.write_text(text.replace(old, new), encoding="utf-8")


def body(path, signature, code):
    text = path.read_text(encoding="utf-8")
    start = text.index("{", text.index(signature)) + 1
    end = text.index("\n    }", start)
    edit(path, text[start:end], "\n        " + code)


def instrument(src, version):
    win = src / "windows.rs"
    tcp = (src / "windows/enrollment/dns_policy/tcp.rs").read_text(encoding="utf-8")
    if f"send({min(version, 7)}, dns, previous, p)?" not in tcp:
        raise ValueError("Unexpected client opcode")
    # Keep both production dispatchers. Substitute only transport and token sources.
    if version == 9:
        edit(win, "fn send_frame(console:", '#[cfg(test)]\n#[path = "mixed.rs"]\nmod mixed;\nfn send_frame(console:')
        text = win.read_text(encoding="utf-8")
        a = text.index("    let expected = match console", text.index("fn send_frame_ready("))
        b = text.index("    profile_wire::client", a)
        edit(win, text[a:b], "")
        edit(win, "write(&h, frame)?;\n        read(&h, max, wait)",
             "mixed::send_frame(console,frame,max,wait)")
        edit(win, """write(&self.pipe, ack)?;
                let payload = read(&self.pipe, MAX_FRAME, 500)?;
                Ok((payload, caller(&self.pipe)?))""", "mixed::challenge(ack)")
    else:
        edit(win, "fn send_frame(console:", """#[cfg(test)]
#[path = "mixed.rs"]
mod mixed;
#[cfg(test)]
use mixed::send_frame;
#[cfg(not(test))]
fn send_frame(console:""")
    edit(win, """let bytes = read(&self.pipe, MAX_FRAME, 500)?;
        let (who, admin) = caller(&self.pipe)?;""",
         "let (bytes, who, admin) = mixed::incoming();")
    edit(win, "self.readonly || !scm::service_token()", "self.readonly || !mixed::service_role()")
    shutil.copyfile(HERE / "mixed.rs", src / "mixed.rs")
    if (HERE / "matrix.rs").is_file():
        shutil.copyfile(HERE / "matrix.rs", src / "matrix.rs")
    file_storage(src)


def file_storage(src):
    storage = src / "windows/storage.rs"
    machine = src / "windows/enrollment/dns_policy/machine.rs"
    ledger = src / "windows/enrollment/operations/registry.rs"
    # File-only storage. Keep Journal, Row, Record and History codecs and readback.
    body(storage, "pub(super) fn load(", 'Journal::decode(&super::mixed::get("intent")?)')
    body(storage, "pub(super) fn decision(", """
        if !std::path::Path::new("tcp").try_exists().map_err(|_|Error::Storage)? {
            return Ok(approval::Record::default())
        }
        approval::Record::decode(&super::mixed::get("tcp")?)""")
    text = storage.read_text(encoding="utf-8")
    start = text.index("// SAFETY:", text.index("pub(super) fn save_decision"))
    end = text.index("if self.decision()? != new", start)
    edit(storage, text[start:end], 'super::mixed::put("tcp", &bytes)?;\n        ')
    body(machine, "fn load(&self)", """
        if !std::path::Path::new("dns").try_exists().map_err(|_|Error::Storage)? {
            return Ok(None)
        }
        Row::decode(&crate::windows::mixed::get("dns")?).map(Some)""")
    text = machine.read_text(encoding="utf-8")
    start = text.index("// SAFETY:", text.index("fn save("))
    end = text.index("Ok(())", start)
    edit(machine, text[start:end], 'crate::windows::mixed::put("dns", &bytes)?;\n        ')
    a = ledger.read_text(encoding="utf-8")
    edit(ledger, a[a.index("impl Backend for Registry {"):a.index("pub(super) struct Rolling")],
         """impl Backend for Registry {
    fn read(&self)->Result<History>{
        if !std::path::Path::new("history").try_exists().map_err(|_| Failure::Storage)? {
            return History::migrate(vec![])
        }
        unpack(&crate::windows::mixed::get("history").map_err(|_|Failure::Storage)?)
    }
    fn save(&mut self,rows:&History)->Result<()> {
        let bytes=pack(rows);
        if &unpack(&bytes)?!=rows{return Err(Failure::Storage)}
        crate::windows::mixed::put("history",&bytes).map_err(|_|Failure::Storage)?;
        if &self.read()?!=rows{return Err(Failure::Storage)}
        Ok(())
    }
}
""")


def build(root, dest, version, env, prepare=instrument):
    dest.mkdir()
    manifest = (root / "Cargo.toml").read_text(encoding="utf-8")
    (dest / "Cargo.toml").write_text(manifest.replace('"crates/guard-ui", ', ''), encoding="utf-8")
    for path in ["Cargo.lock", "kernel/protocol/src/observation.rs"]:
        (dest / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / path, dest / path)
    for name in ["runtime", "service", "vpn", "driver-api", "policy", "dns", "config", "wfp"]:
        base = root / "crates" / ("guard-" + name)
        files = [base / "Cargo.toml", *(base / "src").rglob("*.rs"), *(base / "examples").rglob("*.rs")]
        for f in files:
            out = dest / f.relative_to(root)
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, out)
    prepare(dest / "crates/guard-runtime/src", version)
    subprocess.run(["cargo", "metadata", "--offline", "--format-version=1",
                    "--filter-platform=x86_64-pc-windows-msvc"], cwd=dest, env=env,
                   stdout=subprocess.DEVNULL, check=True)
    proc = subprocess.run(["cargo", "test", "--no-run", "--offline", "--locked", "-p",
                           "guard-runtime", "--lib", "--message-format=json"],
                          cwd=dest, env=env, stdout=subprocess.PIPE, encoding="utf-8")
    exe = None
    for line in proc.stdout.splitlines():
        obj = json.loads(line)
        if obj.get("executable"):
            exe = Path(obj["executable"])
        if obj.get("message", {}).get("level") == "error":
            print(obj["message"]["rendered"], file=sys.stderr)
    proc.check_returncode()
    return shutil.copyfile(exe, dest / "peer.exe")


def main():
    if len(sys.argv) != 3:
        raise SystemExit("run.py SOURCE_5 SOURCE_7")
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        root = Path(tmp)
        env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(root / "target"),
                   CARGO_INCREMENTAL="0", CARGO_PROFILE_TEST_DEBUG="0")
        bins = {v: build(Path(src).resolve(), root / str(v), v, env)
                for v, src in zip([5, 7], sys.argv[1:])}
        for client, server in [(5, 7), (7, 5), (5, 5), (7, 7)]:
            work = root / f"case-{client}-{server}"
            work.mkdir()
            print(work.name, flush=True)
            subprocess.run([bins[client], "--exact", "windows::mixed::client", "--nocapture"],
                           cwd=work, env=dict(env, MIX_PEER=str(bins[server]), MIX_CASE=work.name),
                           timeout=40, check=True)


if __name__ == "__main__":
    main()
