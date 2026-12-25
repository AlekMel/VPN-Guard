# SPDX-License-Identifier: GPL-3.0-only
"""Isolated Windows regression. Never edit production sources or open a device."""
import os
import subprocess
import tempfile
from pathlib import Path
from check import HERE, build, edit


def prepare(src, _):
    win = (src / "windows.rs").read_text(encoding="utf-8")
    start = win.index("let at = kext::interrupt_ticks();", win.index("last_profile.elapsed()"))
    hook = win[start:win.index("if cfg!", start)]
    base = src / "windows" / "enrollment"
    enroll = base.with_suffix(".rs")
    plan = base / "plan.rs"
    tests = base / "dns_policy" / "tests.rs"
    # Model durable storage, event clock, process selection and TCP routes only.
    with enroll.open("a", encoding="utf-8") as f:
        f.write("""
thread_local! {
    static POLL_J: std::cell::RefCell<Option<Journal>> = Default::default();
    static POLL_REASON: kext::AppFailure = Default::default();
}
""")
    edit(enroll, "fn current_journal(&self) -> Option<Journal> {", """
    fn current_journal(&self) -> Option<Journal> { POLL_J.with(|j|j.borrow().clone()) }
    fn unused_journal(&self) -> Option<Journal> {""")
    edit(enroll, "|| live::Observation::capture(&c.profile, reason),",
         "|| { reason.set(POLL_REASON.with(|r|r.get())); None },")
    text = plan.read_text(encoding="utf-8")
    edit(plan, text[text.index("let observation = c.observation"):text.index("Ok(Input {")],
         'let epoch=3; let (local,until)=("192.0.2.7:4040".parse().unwrap(),7);\n')
    edit(plan, "epoch: watch::epoch()?,", "epoch: 3,")
    edit(tests, "let mut unbound = approved;", """
    {
        use crate::windows::{gate_note,kext,enrollment::{Confirmed,POLL_J,POLL_REASON}};
        let decisions=&mut s;
        POLL_J.with(|v| *v.borrow_mut()=Some(j.clone()));
        *decisions.active.0.lock().unwrap()=Some(Confirmed{
            session:[7;32],gate:None,dns_salt:decisions.policy.salt,
            profile:p.clone(),observation:None,dns_lease:None,record:approved,
        });
        for (error,stop,code) in [
            (None,Stop::IndependentEvidenceMissing,Some(3)),
            (Some(Stop::MultipleApplications),Stop::MultipleApplications,Some(1)),
            (Some(Stop::ApplicationUnverified),Stop::ApplicationUnverified,Some(2)),
            (Some(Stop::StaleTcp),Stop::StaleTcp,None),
            (None,Stop::NoApproval,None),
        ] {
            if stop==Stop::NoApproval {decisions.active.invalidate();}
            POLL_REASON.with(|r|r.set(error));
            """ + hook + """
            let _=event;
            assert_eq!(decisions.gate.stopped_before_open(),Some(stop));
            let scope=decisions.active.note_scope(Some(&j));
            let query=[b"VGG1".as_slice(),&j.revision.to_le_bytes(),&approved.profile,
                &crate::sha256(p.app.path.to_ascii_lowercase().as_bytes())].concat();
            let reply=gate_note::reply(&query,j.owner,&j,scope,decisions.gate.note.as_ref());
            assert_eq!(reply.ok().map(|b|b[44]),code);
            assert_eq!(decisions.gate.note.is_some(),code.is_some());
        }
    }
    let mut unbound = approved;""")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=HERE) as folder:
        root = Path(folder)
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_PROFILE_TEST_DEBUG="0",
                   CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(root / "target"))
        exe = build(HERE.parents[1], root / "build", 9, env, prepare)
        subprocess.run([exe, "--exact", "windows::enrollment::dns_policy::tests::gate_input_requires_two_current_approvals"],
                       cwd=root, env=env, check=True, timeout=30)
