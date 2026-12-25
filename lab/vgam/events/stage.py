# SPDX-License-Identifier: GPL-3.0-only
"""Stage sources only. No execution of guest code."""
from pathlib import Path
import shutil
import sys

here = Path(__file__).resolve().parent
src = here.parents[2]
dst = Path(sys.argv[1]).resolve()
dst.mkdir()

def copy(path):
    out = dst / path
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src/path, out)

for path in ["Cargo.toml", "Cargo.lock", "lab/vgam/client.rs", "lab/vgam/tests.rs",
             "kernel/protocol/src/observation.rs", "kernel/driver/src/instance.rs", "kernel/driver/src/app_measure.rs", "kernel/driver/src/app_order.rs",
             "kernel/driver/src/app_load.rs", "kernel/driver/src/app_result.rs"]:
    copy(path)
for crate in (src/"crates").glob("guard-*"):
    if crate.name != "guard-ui" and (crate/"Cargo.toml").exists():
        copy(crate.relative_to(src)/"Cargo.toml")
        for part in ["src", "examples"]:
            for f in (crate/part).rglob("*.rs"):
                copy(f.relative_to(src))

runtime = dst/"crates/guard-runtime"
guest = runtime/"src/windows/vgam_guest.rs"
def edit(path, old, new):
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise ValueError(f"review changed source {path}")
    path.write_text(text.replace(old, new), encoding="utf-8")

edit(dst/"Cargo.toml", '"crates/guard-ui", ', '')
edit(runtime/"Cargo.toml", '"Win32_Foundation",',
     '"Win32_Foundation", "Win32_System_Diagnostics_Etw", "Win32_System_Time", "Win32_System_Performance",')
# The unit tests include the kernel model. Recognize its cfg without
# exposing a Cargo switch or enabling the driver's implementation here.
with (runtime/"Cargo.toml").open("a", encoding="utf-8") as manifest:
    manifest.write("""
[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(feature, values("app-events"))'] }
""")
shutil.copyfile(here/"events.rs", guest.with_name("events.rs"))
shutil.copyfile(here/"tests.rs", guest.with_name("event_tests.rs"))
sender = (src / "kernel/driver/src/app_events.rs").read_text(encoding="utf-8")
if "fn reject(" not in sender:
    raise ValueError("sender must support VGMR1 events 3 and 4")
guest.with_name("sender_test.rs").write_text(
    sender + "\n" + (here/"sender_test.rs").read_text(encoding="utf-8"), encoding="utf-8")
with guest.with_name("events.rs").open("a", encoding="utf-8") as file:
    file.write('\n#[cfg(test)]\n#[path = "sender_test.rs"]\nmod sender_test;\n')
edit(guest, "use super::*;", '#[path="events.rs"] mod events;\nuse super::*;')
edit(guest, 'if cmd == "measure" {', '''if cmd == "measure" {
                return events::capture(|| {''')
edit(guest, 'println!("VGAM Partial, Reset verified. Mapping UNKNOWN. NO_GRANT");',
     '''println!("VGAM Partial, Reset verified. Mapping UNKNOWN. NO_GRANT");
                Ok(())
                });''')
edit(guest, 'write(pipe, &offer)?;', 'events::before(tag)?;\n    write(pipe, &offer)?;')
edit(guest, 'let result = correlate(&offer, &reply)?;',
     'let result = correlate(&offer, &reply)?;\n    events::after(tag)?;')
