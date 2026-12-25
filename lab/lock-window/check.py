# SPDX-License-Identifier: GPL-3.0-only
"""Only a private --lib test build. No live service or WFP calls."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def prepare(root, dest):
    files = [root / p for p in ("Cargo.toml", "Cargo.lock",
             "kernel/protocol/src/observation.rs", "lab/core-build/Cargo.toml")]
    files.extend((root / "lab/core-build").glob("*.rs"))
    for pattern in ("guard-*/Cargo.toml", "guard-*/src/**/*.rs", "guard-*/examples/**/*.rs"):
        files.extend((root / "crates").glob(pattern))
    for src in files:
        out = dest / src.relative_to(root)
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, out)

    ui = dest / "crates/guard-ui/src"

    def change(name, changes):
        path = ui / name
        data = path.read_text(encoding="utf-8")
        for old, new in changes:
            if old not in data:
                raise ValueError(f"{name}: fixture seam missing: {old}")
            data = data.replace(old, new)
        path.write_text(data, encoding="utf-8")

    # Redirect only in this throwaway GUI test copy. Use production actions,
    # recovery checks, dialog, receiver retirement and painting.
    change("ui.rs", [
        ("network::Network, request};", "network::Network};\n#[cfg(test)] #[path=\"lock_window.rs\"] mod lock_window;\nuse lock_window::request;"),
        ("bridge::target()", "lock_window::target()"),
        ("super::setup::admin()", "true"),
        ("if !setup::admin()", "if false"),
        ("pending::wait(setup::verify_running,", "pending::wait(|| Ok::<(), &'static str>(()),"),
        ("guard_runtime::network_status(pid, s.revision)", "Err::<Network,_>(Error::Unsupported)"),
        ("guard_runtime::vpn_review(pid,s.revision,&path)", "Err::<guard_runtime::network::Review,_>(Error::Unavailable)"),
        ("Probe::read()", "overview_tests::initial_probe()"),
        ("guard_runtime::inventory::Inventory::read()", "Default::default()"),
        ("10 => scan(),", "10 => (),"),
    ])
    change("lock_recovery.rs", [
        ("bridge::target()", "lock_window::target()"),
        ("guard_runtime::installed_lock(", "lock_window::inventory("),
        ("guard_runtime::vpn_review(None, s.revision, &path)", "Err::<guard_runtime::network::Review,_>(Error::Unavailable)"),
    ])
    change("pending.rs", [
        ("let _ = tx.send(result);", "if tx.send(result).is_err() { super::lock_window::retired(); }"),
    ])
    change("overview_tests.rs", [
        ('capture(h, "focus.bmp");', '''capture(h, "focus.bmp");
        if cfg!(test) { lock_window::run(h, capture); DestroyWindow(h); return; }'''),
    ])
    shutil.copyfile(HERE / "lock_window.rs", ui / "lock_window.rs")


def main():
    if sys.platform != "win32" or len(sys.argv) != 2:
        raise SystemExit("python -B lab/lab/lock-window/check.py SOURCE")
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        dest = Path(tmp)
        prepare(Path(sys.argv[1]).resolve(), dest)
        env = dict(os.environ, CARGO_TARGET_DIR=str(dest / "target"), CARGO_INCREMENTAL="0",
                   CARGO_NET_OFFLINE="true", CARGO_PROFILE_TEST_DEBUG="0", CARGO_PROFILE_DEV_DEBUG="0")
        env.pop("VG_OVERVIEW_SESSION", None)
        subprocess.run(["cargo", "test", "--offline", "--locked", "-j", "1", "-p", "guard-ui",
                        "--lib", "--", "--exact", "ui::overview_tests::overview_wizard",
                        "--ignored", "--nocapture"], cwd=dest, env=env, check=True, timeout=360)
        work, = (dest / "crates/guard-ui").glob("overview-*")
        for file in ("unknown.bmp", "remains.bmp", "absent.bmp"):
            shutil.copyfile(work / file, HERE / f"{dest.name}-{file}")
        print("PASS", dest.name)


if __name__ == "__main__":
    main()
