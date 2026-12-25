# SPDX-License-Identifier: GPL-3.0-only
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from run import build, HERE


def main():
    if len(sys.argv) != 4:
        raise SystemExit("channel.py SOURCE_5 DNS_CLEAN PATCHED")
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        root = Path(tmp)
        env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(root / "target"),
                   CARGO_INCREMENTAL="0", CARGO_PROFILE_TEST_DEBUG="0")
        bins = {v: build(Path(src).resolve(), root / str(v), v, env)
                for v, src in zip([5, 8, 9], sys.argv[1:])}
        seed = root / "prepare-9-9-0-9"

        def case(name, client, server, full=False, replacement=9):
            work = root / f"{name}-{client}-{server}-{int(full)}-{replacement}"
            if full:
                shutil.copytree(seed, work)
            else:
                work.mkdir()
            print(work.name, flush=True)
            subprocess.run([bins[client], "--exact", "windows::mixed::matrix::channel", "--nocapture"],
                           cwd=work, env=dict(env, MIX_PEER=str(bins[server]), MIX_CASE=name,
                                              REPLACEMENT=str(bins[replacement])),
                           timeout=40, check=True)

        case("prepare", 9, 9)
        for full in [False, True]:
            for old in [5, 8]:
                case("mixed", old, 9, full)
                case("mixed", 9, old, full)
            for replacement in [8, 9]:
                case("switch", 9, 9, full, replacement)
            case("compatible", 9, 9, full)


if __name__ == "__main__":
    main()
