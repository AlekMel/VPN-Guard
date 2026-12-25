# SPDX-License-Identifier: GPL-3.0-only
import os, secrets, subprocess, sys, tempfile
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"dns-mixed"))
import named
from run import build,edit

def prepare(src,ver):
    named.prepare(src,ver)
    peer=src/"named.rs"
    win=src/"windows.rs"
    edit(peer,"let _ = client_pid();",'let _ = client_pid(); put("intent",&approval::tests::fixture().0.encode()).unwrap();')
    edit(peer,"mode: AccessMode::Journal,", "mode: AccessMode::Single,")
    edit(peer,"if admin {",'if Path::new("foreign").exists() {')
    edit(win,"|| !self.mode.block()\n                || !scm::service_token()","|| !self.mode.block()\n                || !mixed::service_role()")
    edit(win,"let live = decisions.active.note_scope(Some(&journal));",
         'if std::path::Path::new("legacy").exists(){return Err(Error::Invalid)} let live=mixed::observe(decisions);')
    with peer.open("a",encoding="utf-8") as file:
        file.write("\n"+(HERE/"test.rs").read_text(encoding="utf-8"))

def test(tmp):
    env=dict(os.environ,CARGO_INCREMENTAL="0",CARGO_PROFILE_TEST_DEBUG="0",CARGO_NET_OFFLINE="true",
             CARGO_TARGET_DIR=str(tmp/"target"),CARGO_BUILD_JOBS="1",TEST_PIPE_ID=secrets.token_hex(16))
    exe=build(HERE.parents[1],tmp/"build",9,env,prepare)
    subprocess.run([exe,"--exact","windows::mixed::gate_read","--nocapture"],env=env,cwd=tmp,timeout=40,check=True)
    assert (tmp/"writes").read_text().splitlines()==["intent"]

if __name__=="__main__":
    if not __debug__ or sys.platform!="win32":
        raise SystemExit("Windows required")
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        test(Path(tmp))
