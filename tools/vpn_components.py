# SPDX-License-Identifier: GPL-3.0-only
"""Read-only Windows binary inventory for S41-S45. No paths or pins in output."""
import ctypes as c
from collections import Counter
import hashlib
import json
import os
from pathlib import PureWindowsPath
import re
import stat
import struct
import sys
import uuid

CONTROLLERS = ("v2rayN.exe", "v2rayN.Desktop.exe")
CORES = ("xray.exe", "sing-box.exe")
FILES = CONTROLLERS + CORES + ("wintun.dll",)
LIMIT = 134217728
# docs/BUILD.md, the disposable VG94 lab DLL only. Never a TUN driver pin.
VG94_DLL = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
ROOTS = {"program files", "program files (x86)", "windows", "programdata", "tools"}
PROJECT = r"C:\Project\Vpn-Guard"
LAB = r"C:\vg-lab\client"


def in_scope(path):
    # Reject UNC, relative, user, redirected and ambiguous paths before any I/O.
    if not re.fullmatch(r"[Cc]:\\[A-Za-z0-9 ._()\\-]+", path):
        return False
    parts = path[3:].lower().split("\\")
    if any(not p or p.endswith((" ", ".")) or p in {
            "users", "appdata", "profiles", "onedrive", "desktop", "downloads", "documents",
            "windowsapps", "private"} for p in parts):
        return False
    return bool(parts[0] in ROOTS or re.fullmatch(r"python[0-9]+", parts[0])
                or parts[:2] in (["vg-lab", "client"], ["project", "vpn-guard"]))


def profile_path(path):
    p = path.lower()
    return (len(path) <= 512 and in_scope(path) and p.endswith(".exe")
            and p.startswith(("c:\\program files\\", "c:\\windows\\system32\\")))


def pe(stream, size):
    def at(offset, length):
        if offset + length > size:
            raise ValueError("truncated")
        stream.seek(offset)
        return stream.read(length)
    if at(0, 2) != b"MZ":
        raise ValueError("DOS")
    pos, = struct.unpack("<I", at(60, 4))
    if at(pos, 4) != b"PE\0\0":
        raise ValueError("PE")
    machine, = struct.unpack("<H", at(pos+4, 2))
    length, = struct.unpack("<H", at(pos+20, 2))
    optional = at(pos+24, length)
    magic, = struct.unpack_from("<H", optional)
    directory = {0x10b: 96, 0x20b: 112}.get(magic)
    if not directory or struct.unpack_from("<I", optional, directory-4)[0] < 5:
        raise ValueError("directory")
    start, count = struct.unpack_from("<II", optional, directory+32)
    if (start or count) and (count < 8 or start < pos+24+length or start+count > size):
        raise ValueError("certificate table")
    return {0x8664: "x64", 0x14c: "x86", 0xaa64: "arm64"}.get(machine, "other"), bool(count)


U, P = c.c_uint32, c.c_void_p


class FileInfo(c.Structure):
    _fields_ = [("size", U), ("path", c.c_wchar_p), ("handle", P), ("subject", P)]


class TrustData(c.Structure):
    _fields_ = [("size", U), ("policy", P), ("sip", P), ("ui", U), ("revocation", U),
                ("choice", U), ("file", c.POINTER(FileInfo)), ("action", U), ("state", P),
                ("url", P), ("flags", U), ("context", U), ("settings", P)]


def offline(path, stream):
    import msvcrt
    trust = c.WinDLL("wintrust.dll", winmode=0x800).WinVerifyTrustEx
    trust.argtypes = [P, P, c.POINTER(TrustData)]
    trust.restype = U
    guid = c.create_string_buffer(uuid.UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le)
    file = FileInfo(c.sizeof(FileInfo), path, msvcrt.get_osfhandle(stream.fileno()), None)
    # Match identity.rs. No UI, cache-only retrieval, whole-chain revocation
    # excluding root. No retry with revocation disabled and no catalog fallback.
    data = TrustData(c.sizeof(TrustData), None, None, 2, 1, 1, c.pointer(file), 1, None,
                     None, 0x1000 | 0x80, 0, None)
    try:
        rc = trust(-1, guid, c.byref(data))
        verified = not rc and bool(data.state)
    finally:
        data.action = 2
        closed = not trust(-1, guid, c.byref(data))
    if not closed:
        return "CLOSE_FAILED"
    return "CACHE_OK" if verified else f"UNVERIFIED_{rc:08X}"


def version(path):
    dll = c.WinDLL("version.dll", winmode=0x800)
    n = dll.GetFileVersionInfoSizeW(path, None)
    if not 0 < n <= 1048576:
        return None
    data = c.create_string_buffer(n)
    ptr, length = P(), U()
    if (dll.GetFileVersionInfoW(path, 0, n, data)
            and dll.VerQueryValueW(data, "\\", c.byref(ptr), c.byref(length))
            and ptr.value and length.value >= 52):
        sig, _, high, low = struct.unpack("<4I", c.string_at(ptr, 16))
        if sig == 0xfeef04bd:
            return f"{high >> 16}.{high & 65535}.{low >> 16}.{low & 65535}"
    return None


def inspect(path):
    # Only ordinary fixed-name files below known, stationary machine roots.
    p = PureWindowsPath(path)
    if not in_scope(path) or p.name not in FILES:
        return None
    for part in reversed(p.parents):
        if os.lstat(part).st_file_attributes & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE):
            raise ValueError("indirect directory")
    meta = os.lstat(path)
    if not stat.S_ISREG(meta.st_mode) or meta.st_file_attributes & (
            stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE):
        raise ValueError("indirect image")
    # WinTrust may reposition the borrowed handle independently of Python.
    with open(path, "rb", buffering=0) as stream:
        machine, embedded = pe(stream, meta.st_size)
        result = dict(name=p.name, machine=machine, version=version(path),
                      path_ok=profile_path(path) if p.suffix == ".exe" else None,
                      size_ok=0 < meta.st_size <= LIMIT,
                      embedded=embedded, trust=offline(path, stream) if embedded else "NO_EMBEDDED")
        if p.name == "wintun.dll" and meta.st_size <= LIMIT:
            stream.seek(0)
            result["vg94_dll_match"] = hashlib.file_digest(stream, "sha256").hexdigest() == VG94_DLL

        def identity(s):
            return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns
        if not (identity(meta) == identity(os.fstat(stream.fileno())) == identity(os.lstat(path))):
            raise ValueError("changed image")
        return result


def registered(stats):
    import winreg as reg
    prefix = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
    for hive in (reg.HKEY_LOCAL_MACHINE, reg.HKEY_CURRENT_USER):
        for view in (reg.KEY_WOW64_32KEY, reg.KEY_WOW64_64KEY):
            access = reg.KEY_READ | view
            for name in CONTROLLERS + CORES:
                try:
                    with reg.OpenKey(hive, prefix + "\\App Paths\\" + name, 0, access) as key:
                        value, _ = reg.QueryValueEx(key, "")
                        stats["app_paths"] += 1
                        if isinstance(value, str) and PureWindowsPath(value.strip('"')).name.lower() == name.lower():
                            yield str(PureWindowsPath(value.strip('"')).parent)
                except FileNotFoundError:
                    pass
                except OSError:
                    stats["registry_errors"] += 1
            try:
                with reg.OpenKey(hive, prefix + "\\Uninstall", 0, access) as root:
                    for i in range(reg.QueryInfoKey(root)[0]):
                        try:
                            with reg.OpenKey(root, reg.EnumKey(root, i), 0, access) as key:
                                display, _ = reg.QueryValueEx(key, "DisplayName")
                                if not isinstance(display, str) or not re.match(
                                        r"(?i)^(v2rayn|xray|sing-box)(?:\b|_)", display):
                                    continue
                                stats["uninstall"] += 1
                                location, _ = reg.QueryValueEx(key, "InstallLocation")
                                if isinstance(location, str):
                                    yield location
                        except FileNotFoundError:
                            pass
                        except OSError:
                            stats["registry_errors"] += 1
            except FileNotFoundError:
                pass
            except OSError:
                stats["registry_errors"] += 1


def blockers(rows):
    issues = []
    controllers = [r for r in rows if r["name"] in CONTROLLERS]
    if not controllers:
        issues.append("NO_CONTROLLER")
    elif not any(r["trust"] == "CACHE_OK" for r in controllers):
        issues.append("CONTROLLER_ORIGIN_REVIEW")
    if not any(r["name"] in CORES and r["path_ok"] and r["size_ok"]
               and r["machine"] == "x64" and r["embedded"] and r["trust"] == "CACHE_OK"
               for r in rows):
        issues.append("NO_CORE_CANDIDATE")
    return issues + ["PROFILE_PINS_NOT_CHECKED", "LIVE_EVIDENCE_REQUIRED"]


def inventory():
    stats = Counter(app_paths=0, uninstall=0, registry_errors=0, unreadable=0)
    roots = {}
    def add(source, raw):
        raw = raw.strip('"').rstrip("\\")
        if not in_scope(raw):
            stats[source + "_excluded"] += 1
            return
        stats[source + "_entries"] += 1
        folders = [raw]
        if source != "PATH" or PureWindowsPath(raw).name.lower() == "v2rayn":
            folders.extend(raw + "\\bin\\" + core for core in ("xray", "sing_box", "sing-box"))
        for folder in folders:
            roots.setdefault(PureWindowsPath(folder), set()).add(source)
    for folder in (LAB, PROJECT, PROJECT+r"\work", PROJECT+r"\tools", PROJECT+r"\lab",
                   PROJECT+r"\third_party\v2rayn"):
        add("project", folder)
    for name in ("v2rayN", "Xray", "sing-box"):
        add("machine", "C:\\Program Files\\"+name)
    for raw in os.environ.get("PATH", "").split(";"):
        add("PATH", raw)
    for raw in registered(stats):
        add("registered", raw)
    rows = []
    for folder, sources in roots.items():
        for name in FILES:
            try:
                row = inspect(str(folder / name))
                if row:
                    rows.append(dict(row, sources=sorted(sources)))
            except (FileNotFoundError, NotADirectoryError):
                continue
            except (OSError, ValueError, struct.error):
                stats["unreadable"] += 1
    return dict(scope=stats, binaries=rows, blockers=blockers(rows), verdict="BLOCKED_ENV")


if __name__ == "__main__":
    if sys.platform != "win32" or c.sizeof(P) != 8:
        sys.exit("Windows x64 required")
    print(json.dumps(inventory(), indent=2))
    sys.exit(1)
