# SPDX-License-Identifier: GPL-3.0-only
"""Test-only copy. No device handle, SCM, registry or network observations."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent/"dns-mixed"))
from run import build, edit, file_storage, body


def prepare(src, _):
    w = src/"windows"
    file_storage(src)
    helpers = (HERE.parent/"dns-mixed/mixed.rs").read_text(encoding="utf-8")
    with (src/"windows.rs").open("a", encoding="utf-8") as f:
        f.write("\nmod mixed {use super::*; use std::{fs,io::Write};\n"
                + helpers[helpers.index("pub(super) fn get("):helpers.index("fn snapshot()")]+"}\n")
    edit(src/"approval_tests.rs", "owner: [5; 32],", 'owner: sha256(b"fixture"),')
    dns = w/"enrollment/dns_policy"
    edit(dns/"mod.rs", "mod tests;", "pub(in crate::windows) mod tests;")
    with (dns/"tests.rs").open("a", encoding="utf-8") as f:
        f.write("\n"+(HERE/"service.rs").read_text(encoding="utf-8"))
    en = w/"enrollment.rs"
    edit(en, "!scm::service_token() || STOP", "STOP")
    edit(en, "let store = storage::Store::machine().ok()?;",
         "let store=std::mem::ManuallyDrop::new(storage::Store::Machine(0));")
    edit(en, "Action::Approve(p) => Some(hold(j, p)?),", "Action::Approve(_) => Some(()),")
    edit(w/"watch.rs", "let value = CHANGES.load(Ordering::Acquire);",
         'return Some(if std::path::Path::new("changed").exists(){5}else{4});'
         'let value = CHANGES.load(Ordering::Acquire);')
    # Model the process & socket sources. Keep local_owner, Window, bind and Channel checks.
    live = w/"live.rs"
    edit(live, "    object: instance::Binding,\n    image: barrier::HeldImage,", "")
    body(live, "fn capture(process: kext::Candidate", 'panic!("no host capture")')
    body(live, "pub(super) fn query<T>(", 'panic!("no device query")')
    body(live, "pub(super) fn current(", 'panic!("no process enumeration")')
    body(live, "fn sample(", """
        Some(Sample{epoch:watch::epoch()?,socket:[1;32],routes:[2;32],dns:[3;32],
            resolvers:Some(["10.0.0.53".parse().unwrap(),"fd00::53".parse().unwrap()])})""")
    body(live, "fn capture(profile: &Profile", """
        let proc=|pid|Arc::new(Process{pid,session:1,started:pid as u64});
        let carrier=proc(7);
        let processes=[carrier.clone(),proc(6),carrier];
        let local="192.0.2.8:44000".parse().unwrap();
        let sample=Self::sample(profile,&processes,local,reason)?;
        Some(Self{processes,local,window:Window::new(sample,2,2)?})""")
    # The actual exact_link matcher runs on this private IP Helper fixture.
    edit(w/"observe.rs", "fn links(selected: [u8; 16]) -> Option<Links> {", """
fn links(_: [u8; 16]) -> Option<Links> {
    Some(Links{signature:[1;32],dns:[2;32],entries:vec![Adapter{
        up:true,dns:vec![],addresses:vec![("192.0.2.8".parse().unwrap(),24)],
        link:Binding{guid:55u128.to_le_bytes(),luid:9,index:4,compartment:1,
                     kind:IF_TYPE_ETHERNET_CSMACD}
    }]})
}
fn unused_links(selected: [u8; 16]) -> Option<Links> {""")
    edit(w/"enrollment/plan.rs", "let plan = Plan {",
         'std::fs::write("assembled",[]).unwrap(); let plan = Plan {')
    k = w/"kext.rs"
    edit(k, "interrupt_ticks() / 10_000_000", "2")
    edit(k, "            FileChannel,", "            model::Wire,")
    edit(k, "let (_image, base, io) = open_device(channel)?;",
         "let (base,io)=(1usize,model::open(channel));")
    edit(k, "identity::loaded_base() == Ok(base)", "base == 1")
    # Reuse only the dual-family input builders, not the direct tests or their driver.
    direct = (ROOT/"crates/guard-service/tests/direct.rs").read_text(encoding="utf-8")
    with (w/"kext/model.rs").open("x", encoding="utf-8") as f:
        f.write((HERE/"model.rs").read_text(encoding="utf-8"))
        for name in ("vpn_fixture", "dual_fixture", "observe_dual", "sample"):
            start = direct.index("fn "+name+"(")
            f.write("\n"+direct[start:direct.index("\n}", start)+2]+"\n")
    with k.open("a", encoding="utf-8") as f:
        f.write("\n#[cfg(test)] mod model;\n")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        root = Path(tmp)
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_PROFILE_TEST_DEBUG="0",
                   CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(root/"target"))
        exe = build(ROOT, root/"build", 9, env, prepare)
        test = "windows::kext::model::service_to_stage"
        run = subprocess.run([exe, "--exact", test, "--nocapture"], cwd=root,
                             env=env, timeout=30, check=True, stdout=subprocess.PIPE)
        if (test+" ... ok").encode() not in run.stdout:
            raise RuntimeError("stage regression did not run")
        print(run.stdout.decode())
