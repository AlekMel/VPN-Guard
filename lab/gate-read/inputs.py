# SPDX-License-Identifier: GPL-3.0-only
"""Actual poll -> optional note -> isolated Windows pipe -> gate_note, offline."""
import os
import secrets
import subprocess
import tempfile
from pathlib import Path
from check import HERE, build, edit, prepare as pipe
from run import body


def prepare(src, version):
    win = src / "windows.rs"
    text = win.read_text(encoding="utf-8")
    start = text.index("let at = kext::interrupt_ticks();", text.index("last_profile.elapsed()"))
    hook = text[start:text.index("if cfg!", start)]
    pipe(src, version)
    w = src / "windows"
    en = w / "enrollment.rs"
    dns = w / "enrollment/dns_policy"
    edit(dns/"mod.rs", "mod tests;", "pub(in crate::windows) mod tests;")
    # Keep stored(), allows(), the real record transitions and process-local salt.
    edit(en, "if !scm::service_token() || STOP", "if !mixed::service_role() || STOP")
    edit(en, "let store = storage::Store::machine().ok()?;",
         "let store = std::mem::ManuallyDrop::new(storage::Store::Machine(0));")
    edit(en, "Action::Approve(p) => Some(hold(j, p)?),", "Action::Approve(_) => Some(()),")
    edit(w/"watch.rs", "let value = CHANGES.load(Ordering::Acquire);",
         "return Some(if std::path::Path::new(\"epoch\").exists(){4}else{3}); "
         "let value = CHANGES.load(Ordering::Acquire);")
    # Advance only the server clock during capture for the expiry case.
    edit(w/"kext.rs", "    ticks\n}", """    ticks + if std::path::Path::new("elapsed").exists()
        {30_000_000} else {0}
}""")
    # No host processes, routes or sockets. Window::new, ready, refresh,
    # gate_input and plan_input remain real. No fixture can provide a carrier.
    live = w/"live.rs"
    body(live, "fn capture(profile: &Profile", """
        use std::path::Path;
        if !Path::new("reading").exists() {return None}
        let start = kext::interrupt_seconds();
        let sample = Sample { epoch: watch::epoch()?, socket:[1;32], routes:[2;32],
            dns:[3;32], resolvers:None };
        let window=Window::new(sample,start,start)?;
        if Path::new("delay").exists(){std::fs::write("elapsed",[]).unwrap();}
        Some(Self { processes:vec![], local:"192.0.2.7:4040".parse().unwrap(),window })""")
    edit(live, "    processes: [Arc<Process>; 3],", "    processes: Vec<Arc<Process>>,")
    edit(live, "let sample = Self::sample(profile, &self.processes, self.local, reason);",
         "let sample = None;")
    edit(live, "        (self.processes[0].pid", "        assert!(!self.processes.is_empty());\n        (self.processes[0].pid")
    with (dns/"tests.rs").open("a", encoding="utf-8") as f:
        f.write((HERE/"inputs.rs").read_text(encoding="utf-8"))
    edit(win, "let live=mixed::observe(decisions);", """
        use enrollment::dns_policy::tests::install;
        let has=|p:&str|std::path::Path::new(p).exists();
        if has("install") {
            std::fs::remove_file("install").unwrap();
            install(decisions,has("manual"));
        }
        if has("poll") {
            std::fs::remove_file("poll").unwrap();
            """ + hook + """
            let _=event;
            if has("delay"){
                assert_eq!(decisions.gate.stopped_before_open(),Some(enrollment::plan::Stop::StaleTcp));
                assert!(decisions.gate.note.is_none());
            }
        }
        let live=decisions.active.note_scope(Some(&journal));""")
    edit(win, "return gate_note::reply(&bytes, who, &journal, live, decisions.gate.note.as_ref());",
         """let mut out=gate_note::reply(&bytes, who, &journal, live, decisions.gate.note.as_ref())?;
            if has("unknown"){out[44]=255;}
            return Ok(out);""")
    with (src/"named.rs").open("a", encoding="utf-8") as f:
        f.write((HERE/"client.rs").read_text(encoding="utf-8"))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        root = Path(tmp)
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_PROFILE_TEST_DEBUG="0",
                   CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(root/"target"),
                   TEST_PIPE_ID=secrets.token_hex(16))
        exe = build(HERE.parents[1], root/"build", 9, env, prepare)
        subprocess.run([exe, "--exact", "windows::mixed::read_inputs", "--nocapture"],
                       cwd=root, env=env, timeout=40, check=True)
        assert (root/"writes").read_text().splitlines() == ["intent"]
