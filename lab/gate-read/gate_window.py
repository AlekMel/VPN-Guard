# SPDX-License-Identifier: GPL-3.0-only
"""Windows: run from lab/gate-read beside check.py. All edits in scratch."""
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0,str(HERE))
import inputs
import window as dns_window
from run import edit, build


def server(src, version):
    inputs.prepare(src, version)
    peer=src/"named.rs"
    win=src/"windows.rs"
    # Decode the GUI fixture using the real profile codec. Keep the same
    # paths, journal and policy vector as inputs.rs, including DNS binding.
    edit(src/"approval_tests.rs", "    (journal, profile)\n}", """
    let profile=Profile::decode(&std::fs::read("gui-profile").unwrap()).unwrap();
    let mut journal=journal;
    journal.current.rules[0].image=profile.app.sha256;
    journal.current.rules[0].file=profile.app.file;
    (journal,profile)
}""")
    edit(win, "use enrollment::dns_policy::tests::install;", """
        if !std::path::Path::new("plan").exists() {
            let live=mixed::observe(decisions);
            check_pipe(&self.pipe,(who,admin))?;
            return gate_note::reply(&bytes,who,&journal,live,decisions.gate.note.as_ref());
        }
        use enrollment::dns_policy::tests::install;""")
    edit(win, "if bytes.starts_with(gate_note::QUERY) {", """
        if bytes.starts_with(gate_note::QUERY) {
            use std::io::Write;
            std::fs::OpenOptions::new().append(true).create(true).open("calls").unwrap()
                .write_all(&[1]).unwrap();""")
    edit(win, "let mut journal = self.store.load()?;", """
        assert!(matches!(req,Request::Status|Request::LockState(1)|Request::Observe(1)));
        let mut journal = self.store.load()?;""")
    edit(win, "return Ok(observe::observe(monitor, rev, &journal.current).encode());",
         """return Ok(network::Network {
            revision:rev, serial:1, event:guard_vpn::monitor::Event::Initial,
            v4:guard_vpn::monitor::Path::Virtual, v6:guard_vpn::monitor::Path::Virtual,
            wifi:network::Wifi::Unset, doh:guard_dns::PolicyHint::Fallback, cores:1,
            virtual_dns:3, dns_routes:3, pair:network::Pair::Same, vpn_rules:1,
            alternate_dns:false,changes:Default::default()
        }.encode());
        }
        if let Request::LockState(rev)=req {
            return Ok([b"VGLK1".as_slice(), &rev.to_le_bytes(), &[0]].concat());""")
    edit(peer,'if Path::new("late").exists() {','''if Path::new("wait-for-change").exists() {
        fs::write("waiting",[]).unwrap();
        let start=Instant::now();
        while Path::new("wait-for-change").exists(){
            assert!(start.elapsed()<Duration::from_secs(3));
            thread::sleep(Duration::from_millis(5));
        }
    }
    if Path::new("late").exists() {''')


def client(dest):
    dns_window.client(ROOT,dest)
    ui=dest/"crates/guard-ui/src"
    cycle=(ui/"profile_dns_cycle.rs").read_text(encoding="utf-8")
    helpers=dns_window.between(cycle,"fn flag(","pub(super) fn dispatch(")+cycle[cycle.index("struct Peer("):]
    (ui/"window_fixture.rs").write_text((HERE/"window_fixture.rs").read_text(encoding="utf-8")+helpers,encoding="utf-8")
    edit(ui/"overview_tests.rs","Duration::from_secs(20)","Duration::from_secs(35)")
    edit(ui/"overview_tests.rs",'capture(h, "focus.bmp");','''capture(h, "focus.bmp");
        if cfg!(test) { window_fixture::run(h, capture); assert_eq!(GetFocus(),h); DestroyWindow(h); return; }''')
    edit(ui/"overview_tests.rs","assert!(bridge::target().is_err());","assert_eq!(bridge::target(), Ok(None));")
    edit(ui/"ui.rs",'#[path = "gate_view.rs"]','''#[cfg(test)]
#[path="window_fixture.rs"]
mod window_fixture;
#[path = "gate_view.rs"]''')
    edit(ui/"ui.rs","let old = SelectObject(self.0, f);","""let old = SelectObject(self.0, f);
            if (x==299 && (y==252 || y==301)) || (x==275 && y==427) {window_fixture::line(self.0,b,s,y);}
            if x==267 && y==539 { window_fixture::drawn(self.0,b,s); }""")
    edit(ui/"ui.rs","10 => scan(),","10 => (),")
    edit(ui/"ui.rs","let inv = guard_runtime::inventory::Inventory::read();\n        APP",
         "let inv = Default::default();\n        APP")
    edit(ui/"bridge.rs","endpoint(&std::env::args().skip(1).collect::<Vec<_>>())","""if std::path::Path::new("preview").exists() {
            endpoint(&["--console".into(),std::fs::read_to_string("peer.pid").unwrap()])
        } else {endpoint(&[])}""")
    runtime=dest/"crates/guard-runtime/src/windows.rs"
    edit(runtime,"assert!(console.is_none());","if let Some(pid)=console {assert_eq!(Ok(pid),scm_pid());}")
    edit(runtime,'read_to_string("peer.pid").map_err(|_|Error::Access)?','read_to_string("peer.pid").map_err(|_|Error::Unavailable)?')
    for file, start, end, body in [
        ("probe.rs","pub(crate) fn local(","pub fn policy(",r'''pub(crate) fn local(path:&str)->Option<File>{
            match path {
                r"C:\Program Files\VPN\app.exe"=>File::open("app.bin").ok(),
                r"C:\Program Files\VPN\core.exe"=>File::open("core.bin").ok(),
                _=>None,
            }
        }
'''),
        ("setup.rs","pub fn admin()", "pub fn elevate(", "pub fn admin()->bool { std::path::Path::new(\"elevated-fixture\").exists() }\n"),
    ]:
        path=ui/file
        edit(path,dns_window.between(path.read_text(encoding="utf-8"),start,end),body)
    edit(ui/"probe.rs","        fs::{MetadataExt, OpenOptionsExt},","")
    edit(ui/"tcp.rs","fn save(v: &Fields)",r'''pub(super) fn switch_profile(){
        let mut v=load().unwrap().unwrap().0;
        v[8]="6".into();
        save(&v).unwrap();
    }
    pub(super) fn seed(){
        let v: Fields=[r"C:\Program Files\VPN\app.exe".into(),r"C:\Program Files\VPN\core.exe".into(),
            r"C:\Program Files\VPN\core.exe".into(),"09".repeat(32),"09".repeat(32),"09".repeat(32),
            "93.184.216.34:443".into(),"5".into(),"17".into(),
            "00000000-0000-0000-0000-000000000002".into(),"0000002a-0000-0000-0000-000000000000".into(),
            "07".repeat(32),"b51382e1ee111568994c4c12b08571d834ea0fcf7824dbd7df8454fff87cd4d6".into()];
        save(&v).unwrap();
        fs::write("gui-profile",parse(&v,[5;32]).unwrap().encode()).unwrap();
    }
    fn save(v: &Fields)''')
    # The first GUID field is byte-swapped by the GUI. 0000002a-... maps to tunnel 42.
    # Expose serialization only in this temporary client build.
    edit(runtime.parent/"approval.rs","pub(crate) fn encode(&self) -> Vec<u8>", "pub fn encode(&self) -> Vec<u8>")
    edit(dest/"crates/guard-runtime/src/windows/gate_note.rs","let owner = process_user().ok()?;","let owner = [5;32];")
    edit(ui/"gate_view.rs","if !std::mem::take(&mut self.requested) {",
         "super::window_fixture::started(); if !std::mem::take(&mut self.requested) {")
    with (ui/"gate_view.rs").open("a",encoding="utf-8") as file:
        file.write("\nimpl View {pub(super) fn idle(&self)->bool { self.worker.is_none() }}\n")


def test(tmp, target):
    env=dict(os.environ,CARGO_INCREMENTAL="0",CARGO_PROFILE_TEST_DEBUG="0",CARGO_PROFILE_DEV_DEBUG="0",
             CARGO_NET_OFFLINE="true",CARGO_TARGET_DIR=str(target),CARGO_BUILD_JOBS="1",TEST_PIPE_ID=secrets.token_hex(16))
    for key in ("VG_OVERVIEW_SESSION","VG_OVERVIEW_DRAFT","TEST_CLIENT"):
        env.pop(key,None)
    dest=tmp/"build"
    env["VG_WINDOW_PEER"]=str(build(ROOT,dest,9,env,server))
    client(dest)
    subprocess.run(["cargo","test","--offline","--locked","-p","guard-ui","--lib","--","--exact",
                    "ui::overview_tests::overview_wizard","--ignored","--nocapture"],cwd=dest,env=env,timeout=300,check=True)
    work,=(dest/"crates/guard-ui").glob("overview-*")
    assert (work/"writes").read_text().splitlines()==["intent"]
    shots=HERE/("gate-shots-"+secrets.token_hex(4))
    shots.mkdir()
    for name in ("binding-expired","no-binding","no-observation","resolver","linked-changed","lost-confirmation","multiple","process","proof","expired","details","back","missing","card-multiple","card-process","clean","preview","standard","offline","profile-change","service"):
        (work/(name+".bmp")).replace(shots/(name+".bmp"))
    print("PASS",shots)


if __name__=="__main__":
    if not __debug__ or sys.platform!="win32":
        raise SystemExit("Windows required")
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        test(Path(tmp),Path(tmp)/"target")
