# SPDX-License-Identifier: GPL-3.0-only
"""Windows only. Run from repo root with --out NEW_DIR --app EXE --transport EXE [--alternate EXE].
The alternate must have different bytes and the same embedded signing certificate as --app.
Only the Rust test runner is executed. Keep --out local and private. See cert-shot-* for screenshots.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("app", "transport", "alternate", "out"):
        parser.add_argument("--" + key, type=Path, required=key != "alternate")
    options = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    out = options.out.resolve()
    out.mkdir()
    env = os.environ.copy()
    env.setdefault("CARGO_TARGET_DIR", str(out / "target"))
    env.setdefault("CARGO_PROFILE_TEST_DEBUG","0")
    env.setdefault("CARGO_INCREMENTAL","0")
    for key, path in zip("ABC", [options.app, options.transport, options.alternate]):
        name = "VG_SOURCE_" + key
        env.pop(name, None)
        if path:
            if path.drive and path.drive.lower() != "c:":
                parser.error("Use local EXE controls on C:")
            src = path.resolve(strict=True)
            if src.drive.lower() != "c:" or src.suffix.lower() != ".exe" or not src.is_file():
                parser.error("Use local EXE controls on C:")
            env[name] = str(src)
    # Use the locked project's test dependencies. Do not register a second copy
    # of the included UI tests in the normal workspace suite.
    build = subprocess.run(
        ["cargo", "test", "--lib", "--locked", "--offline", "--no-run", "-p", "guard-ui",
         "-j", "1", "--message-format=json-render-diagnostics"],
        cwd=root, env=env, stdout=subprocess.PIPE, check=True,
    )
    args = ["rustc", "--edition=2024", "--test", "tools/profile_fileid.rs"]
    required = {"windows_sys", "guard_runtime", "guard_policy", "guard_config",
                "guard_driver_api", "vg_core_build"}
    for line in build.stdout.splitlines():
        event = json.loads(line)
        for link in event.get("linked_paths", []):
            args.extend(["-L", link])
        name = event.get("target", {}).get("name")
        for artifact in event.get("filenames", []):
            if artifact.endswith(".rlib"):
                args.extend(["-L", f"dependency={Path(artifact).parent}"])
        if name in required:
            lib = next(Path(f) for f in event["filenames"] if f.endswith(".rlib"))
            args.extend(["--extern", f"{name}={lib}"])
            required.remove(name)
    if required:
        raise RuntimeError(f"Missing test dependencies: {required}")
    runner = out / "profile-fileid-test.exe"
    subprocess.run([*args, "-o", runner], cwd=root, env=env, check=True)
    subprocess.run([runner, "--exact", "signed_replacement", "--nocapture"],
                   cwd=out, env=env, check=True, timeout=120)


if __name__ == "__main__":
    main()
