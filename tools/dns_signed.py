# SPDX-License-Identifier: GPL-3.0-only
"""Windows-only VG94 lab journal. No service admission or isolation verdict."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import re
import secrets
import struct
import subprocess
import time

from dns_pair import check
from ipaddress import IPv4Address

GUEST = "169.254.79.45"
MAIN = "169.254.184.77"
ROLES = ("vg", "alt", "open", "close")
LIFETIME = 600_000
DLL = C.WinDLL("bcrypt")
H = C.c_void_p
U = C.c_uint32
P = C.POINTER
B = C.c_char_p
W = C.c_wchar_p


def api(name, *args):
    fn = getattr(DLL, "BCrypt" + name)
    fn.argtypes = args
    fn.restype = C.c_int32

    def call(*values):
        if fn(*values) != 0:
            raise ValueError("CNG_" + name)
    return call


begin = api("OpenAlgorithmProvider", P(H), W, W, U)
end = api("CloseAlgorithmProvider", H, U)
generate = api("GenerateKeyPair", H, P(H), U, U)
finalize = api("FinalizeKeyPair", H, U)
destroy = api("DestroyKey", H)
export = api("ExportKey", H, H, W, B, U, P(U), U)
load = api("ImportKeyPair", H, H, W, P(H), B, U, U)
sign = api("SignHash", H, H, B, U, B, U, P(U), U)
verify = api("VerifySignature", H, H, B, U, B, U, U)


class Key:
    """Ephemeral ECDSA P-256. Only public X||Y leaves CNG."""
    def __init__(self, pin=None):
        self.alg, self.key = H(), H()
        begin(C.byref(self.alg), "ECDSA_P256", None, 0)
        try:
            if pin is None:
                generate(self.alg, C.byref(self.key), 256, 0)
                finalize(self.key, 0)
                blob, n = C.create_string_buffer(72), U()
                export(self.key, None, "ECCPUBLICBLOB", blob, 72, C.byref(n), 0)
                if n.value != 72:
                    raise ValueError("BAD_PUBLIC_KEY")
                self.pin = blob.raw[8:].hex()
            else:
                if not re.fullmatch("[0-9a-f]{128}", pin):
                    raise ValueError("BAD_PIN")
                blob = b"ECS1" + struct.pack("<I", 32) + bytes.fromhex(pin)
                load(self.alg, None, "ECCPUBLICBLOB", C.byref(self.key), blob, 72, 0)
        except BaseException:
            self.close()
            raise

    def close(self):
        try:
            if self.key:
                destroy(self.key)
        finally:
            end(self.alg, 0)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def signature(self, digest):
        out, n = C.create_string_buffer(64), U()
        sign(self.key, None, digest, len(digest), out, 64, C.byref(n), 0)
        if n.value != 64:
            raise ValueError("BAD_SIGNATURE")
        return out.raw


def now():
    return time.time_ns() // 1_000_000


def validate(base, alt, token):
    ip = IPv4Address(alt)
    if (not ip.is_link_local or ip.packed[2] in (0, 255) or alt in (MAIN, GUEST)
            or not 1 <= base <= 65533 or not re.fullmatch("[0-9a-f]{32}", token)
            or int(token, 16) == 0):
        raise ValueError("BAD_CONTEXT")


def digest(role, token, body):
    # Same Challenge construction as preplan.rs, disjoint role domains.
    context = hashlib.sha256(body).digest()
    return hashlib.sha256(b"VG-DNS-1/journal/" + role.encode("ascii")
                          + bytes.fromhex(token) + context).digest()


def envelope(key, role, token, base, alt, start, stop, code, log):
    body = f"{role} {token} {base} {alt} {start} {stop} {code}\n".encode() + log
    return key.signature(digest(role, token, body)) + body


def collect(folder, role, base, alt):
    # Only launch the installed lab executable. Never sign a supplied log.
    if not folder.is_dir():
        raise ValueError("MISSING_OUTPUT_FOLDER")
    with Key() as key:
        print(role, key.pin, flush=True)
        token = input("Registered run nonce: ").strip()
        validate(base, alt, token)
        for part in (("open", "close") if role == "guest" else (role,)):
            if part == "close" and input("After VG94 trial type close: ") != "close":
                raise ValueError("CANCELLED")
            exe = "tun-observer.exe" if part == "vg" else "alt.exe"
            args = ["series", str(base)] if part == "vg" else [
                "watch" if part == "alt" else part, str(base), token, alt, GUEST]
            path = Path(__file__).resolve().with_name(exe)
            start = now()
            with (folder / (part + ".sig")).open("xb") as out:
                with subprocess.Popen([str(path), "--run", token, *args],
                                      stdout=subprocess.PIPE, stdin=subprocess.DEVNULL) as child:
                    log = bytearray()
                    for line in child.stdout:
                        if len(log) + len(line) > 65536:
                            child.kill()
                            raise ValueError("OVERSIZE")
                        log.extend(line)
                        print(line.decode("ascii").rstrip(), flush=True)
                    code = child.wait()
                out.write(envelope(key, part, token, base, alt, start, now(), code, log))
            if code:
                raise ValueError("SOURCE_FAILED_" + part)


def initialize(state, base, alt, pins):
    token = secrets.token_hex(16)
    validate(base, alt, token)
    if len(set(pins)) != 3:
        raise ValueError("REUSED_PIN")
    for pin in pins:
        with Key(pin):
            pass
    raw = json.dumps([token, base, alt, now(), pins]).encode("ascii")
    with state.open("xb") as f:
        f.write(raw)
    with state.with_name(token + ".pending").open("xb") as f:
        f.write(hashlib.sha256(raw).digest())
    return token


def inspect_report(data, role, token, base, alt, pin, issued, current):
    if not 64 < len(data) <= 65792:
        raise ValueError("BAD_SIZE")
    signature, body = data[:64], data[64:]
    with Key(pin) as key:
        verify(key.key, None, digest(role, token, body), 32, signature, 64, 0)
    header, log = body.split(b"\n", 1)
    label, nonce, phase, peer, start, stop, code = header.decode("ascii").split(" ")
    if (label, nonce, phase, peer) != (role, token, str(base), alt):
        raise ValueError("MIXED_RUN")
    start, stop = int(start), int(stop)
    if not issued <= start <= stop <= current or stop-start > (
            {"vg": 185000, "alt": 245000}.get(role, 6000)):
        raise ValueError("STALE_REPORT")
    lines = log.decode("ascii").splitlines()
    if not lines or lines[0] != f"RUN token={token}" or not log.endswith(b"\n"):
        raise ValueError("BAD_MARKER")
    stamps = [int(x) for x in re.findall(r"unix_ms=(\d+)", "\n".join(lines))]
    if stamps != sorted(stamps) or any(t < start or t > stop for t in stamps):
        raise ValueError("BAD_RX_TIME")
    return lines[1:], stamps, start, stop, code


# Installed by the verifier operator in the trusted tools directory only.
CHECKER = Path(__file__).resolve().with_name("tun-check.exe")


def check_hold(path, exit_code, token, base):
    if exit_code != 0:
        return "HOLD_EXIT"
    try:
        with path.open("rb") as stream:
            log = stream.read(65537)
        if not log or len(log) > 65536:
            return "HOLD_REJECTED"
        if not CHECKER.is_file() or CHECKER.is_symlink():
            return "HOLD_UNAVAILABLE"
        result = subprocess.run(
            [str(CHECKER), "--run", token, "check-hold", str(base)],
            cwd=CHECKER.parent, input=log, capture_output=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return "HOLD_UNAVAILABLE"
    expected = (f"RUN token={token}\n"
                f"LOCAL_SERIES token={token} base={base} isolation=UNVERIFIED NO_GRANT\n")
    if result.returncode or result.stderr or result.stdout.replace(b"\r\n", b"\n") != expected.encode("ascii"):
        return "HOLD_REJECTED"
    return "CORRELATED_WITH_HOLD_ONLY"


def series_matches(path, token, base):
    # The complete bounded record is data. Never interpret a command or path.
    expected = "".join(f"VG94 token={token} base={base} id={i} exit=0 match=4/4\n"
                       for i in range(base, base+3)) + f"COMPLETE token={token} base={base}\n"
    try:
        with path.open("rb") as stream:
            return stream.read(513) == expected.encode("ascii")
    except OSError:
        return False


def review(state, folder, *, hold=None):
    # State and the spent ledger must stay in the trusted verifier directory.
    raw = state.read_bytes()
    token, base, alt, issued, pins = json.loads(raw.decode("ascii"))
    validate(base, alt, token)
    current = now()
    if not issued <= current < issued + LIFETIME:
        raise ValueError("EXPIRED")
    if len(pins) != 3 or len(set(pins)) != 3:
        raise ValueError("BAD_PINS")
    spent = state.with_name(token + ".used")
    if spent.exists():
        raise ValueError("REPLAY")
    pending = state.with_name(token + ".pending")
    if not pending.is_file() or pending.read_bytes() != hashlib.sha256(raw).digest():
        raise ValueError("HISTORY_LOST")
    if {p.name for p in folder.iterdir()} != {r + ".sig" for r in ROLES}:
        raise ValueError("INCOMPLETE_OR_EXTRA")
    rows = {}
    for role, pin in zip(ROLES, [*pins, pins[-1]], strict=True):
        with (folder / (role + ".sig")).open("rb") as f:
            data = f.read(65793)
        rows[role] = inspect_report(data, role, token, base, alt, pin, issued, current)
    result = check(folder, base, token, alt, reader=lambda p: rows[p.stem][0])
    if result == "CORRELATED_ONLY":
        if any(row[4] != "0" for row in rows.values()):
            raise ValueError("SOURCE_EXIT")
        vg, other = rows["vg"][1], rows["alt"][1]
        a, b = rows["open"][2:4], rows["close"][2:4]
        if not (len(vg) == 12 and len(other) == 4 and
                a[0] <= other[0] <= other[1] <= a[1] < vg[0] <= vg[-1]
                < b[0] <= other[2] <= other[3] <= b[1]):
            raise ValueError("UNBRACKETED")
        # Only supplement an already complete signed calibration. Consume
        # the same pending ticket even if the local check fails.
        if hold is not None:
            log, code, series = hold
            if not series_matches(series, token, base):
                result = "SERIES_REJECTED"
            else:
                result = check_hold(log, code, token, base)
    if not current <= now() < issued + LIFETIME:
        raise ValueError("CLOCK_OR_EXPIRY")
    # Windows same-directory rename consumes the only pending ticket.
    # A crash or missing spent file cannot recreate it.
    pending.rename(spent)
    with spent.open("w", encoding="ascii") as f:
        f.write(result + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    for name in ("init", "source", "review", "review-hold"):
        p = modes.add_parser(name)
        if name != "source":
            p.add_argument("state", type=Path)
        if name != "init":
            p.add_argument("folder", type=Path)
        if name == "review-hold":
            p.add_argument("log", type=Path)
            p.add_argument("owner_exit", type=int)
            p.add_argument("series", type=Path)
        if name in ("init", "source"):
            p.add_argument("base", type=int)
            p.add_argument("alt")
        if name == "source":
            p.add_argument("role", choices=["vg", "alt", "guest"])
    args = parser.parse_args()
    if args.action == "init":
        pins = [input(role + " trusted pin: ").strip() for role in ("vg", "alt", "guest")]
        print(initialize(args.state, args.base, args.alt, pins))
    elif args.action == "source":
        collect(args.folder, args.role, args.base, args.alt)
    else:
        hold = (args.log, args.owner_exit, args.series) if args.action == "review-hold" else None
        result = review(args.state, args.folder, hold=hold)
        print(result, "isolation=UNVERIFIED")
        return int(result != ("CORRELATED_WITH_HOLD_ONLY" if hold else "CORRELATED_ONLY"))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, EOFError, ValueError, TypeError, IndexError) as error:
        print("REJECTED", error, "isolation=UNVERIFIED")
        raise SystemExit(1)
