# SPDX-License-Identifier: GPL-3.0-only
"""Exercise only our child window with isolated drafts. The optional service fixture uses loopback DNS only."""
import ctypes as ct
from ctypes import wintypes as wt
import json
import msvcrt
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

user = ct.WinDLL("user32", use_last_error=True)
enum_callback = ct.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
user.EnumWindows.argtypes = [enum_callback, wt.LPARAM]
user.EnumChildWindows.argtypes = [wt.HWND, enum_callback, wt.LPARAM]
user.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user.GetWindowThreadProcessId.argtypes = [wt.HWND, ct.POINTER(wt.DWORD)]
user.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ct.c_int]
user.GetDlgItem.argtypes = [wt.HWND, ct.c_int]
user.GetDlgItem.restype = wt.HWND
user.GetDlgCtrlID.argtypes = [wt.HWND]
user.IsWindowVisible.argtypes = [wt.HWND]
user.IsWindowEnabled.argtypes = [wt.HWND]
user.GetGuiResources.argtypes = [wt.HANDLE, wt.DWORD]
user.GetGuiResources.restype = wt.DWORD
user.SendMessageTimeoutW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM,
                                     wt.UINT, wt.UINT, ct.POINTER(ct.c_size_t)]


def wait(check, timeout=12):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        result = check()
        if result:
            return result
        time.sleep(.05)
    raise AssertionError(f"Timeout waiting for {check}")


def window(pid, kind):
    found = []

    @enum_callback
    def visit(h, _):
        owner = wt.DWORD()
        user.GetWindowThreadProcessId(h, ct.byref(owner))
        if owner.value == pid:
            name = ct.create_unicode_buffer(256)
            user.GetClassNameW(h, name, len(name))
            if name.value == kind and user.IsWindowVisible(h):
                found.append(h)
        return True
    user.EnumWindows(visit, 0)
    return found[0] if found else None


class Desktop(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = self.root / "VpnGuard"
        self.path = self.data / "draft.txt"
        self.exe = self.root / "Fixture.exe"
        shutil.copyfile(cli, self.exe)

    def launch(self, *args):
        if args:
            self.data = self.root / "VpnGuardPreview"
            self.path = self.data / "draft.txt"
        self.proc = subprocess.Popen([gui, *args], env=dict(os.environ, LOCALAPPDATA=str(self.root)))
        self.addCleanup(self.stop)
        self.h = wait(lambda: window(self.proc.pid, "VpnGuardDashboard"))
        self.sync()

    def sync(self):
        value = ct.c_size_t()
        self.assertTrue(user.SendMessageTimeoutW(self.h, 0, 0, 0, 2, 4000, ct.byref(value)))
        time.sleep(.15)

    def stop(self):
        if self.proc.poll() is None:
            user.PostMessageW(self.h, 0x10, 0, 0)
            try:
                self.proc.wait(4)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                self.fail("UI did not respond to WM_CLOSE")
        self.assertEqual(self.proc.returncode, 0)

    def click(self, x, y):
        for msg in (0x201, 0x202):
            self.assertTrue(user.PostMessageW(self.h, msg, 0, x | (y << 16)))
        self.sync()

    def dialog(self, button, path=None):
        h = wait(lambda: window(self.proc.pid, "#32770"))
        if path:
            buf = ct.create_unicode_buffer(str(path))
            value = ct.c_size_t()
            edits = []

            @enum_callback
            def visit(child, _):
                name = ct.create_unicode_buffer(256)
                user.GetClassNameW(child, name, len(name))
                if name.value == "Edit" and user.GetDlgCtrlID(child) in (0x47C, 0x480) and user.IsWindowVisible(child):
                    edits.append(child)
                return True
            def file_edit():
                edits.clear()
                user.EnumChildWindows(h, visit, 0)
                return edits[0] if len(edits) == 1 else None
            edit = wait(file_edit)
            self.assertTrue(user.SendMessageTimeoutW(edit, 0xC, 0,
                            ct.addressof(buf), 2, 3000, ct.byref(value)))
        item = wait(lambda: user.GetDlgItem(h, button) or (user.GetDlgItem(h, 2) if button == 1 and not path else None))
        self.assertTrue(user.PostMessageW(item, 0xf5, 0, 0))
        wait(lambda: window(self.proc.pid, "#32770") != h)

    def test_cli(self):
        for cmd in ["doctor", "status"]:
            p = subprocess.run([cli, cmd], capture_output=True)
            self.assertEqual(p.returncode, 6)
            d = json.loads(p.stdout)
            self.assertIs(d["protection_verified"], False)
            self.assertIsNone(d["vpn_ready"])
            self.assertFalse(d["preview"])
            for name in ("wfp_sublayer", "virtual_up", "virtual_default_routes", "dns_adapters"):
                self.assertIn(name, d["observations"])
            self.assertIsNot(d["intent"]["applied"], True)
            self.assertNotIn(str(self.root), str(d))
        self.assertEqual(subprocess.run([cli, "validate", self.exe]).returncode, 2)
        template = cli.resolve().with_name("policy.example.toml")
        if not template.exists():
            template = Path("examples/policy.example.toml").resolve()
        result = subprocess.run([cli, "validate", template], capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"UnresolvedEnrollment", result.stdout)

    def test_bad_store_keeps_original(self):
        self.data.mkdir()
        self.path.write_bytes(b"broken")
        self.launch()
        self.click(71, 189)
        self.click(840, 143)
        self.dialog(1)
        self.stop()
        self.assertEqual(self.path.read_bytes(), b"broken")

    def test_modal_owner_lifetime(self):
        self.launch()
        self.click(71, 189)
        samples = []
        for _ in range(int(os.environ.get("VG_DIALOG_CYCLES", "2"))):
            self.click(840, 143)
            picker = wait(lambda: window(self.proc.pid, "#32770"))
            wait(lambda: user.GetDlgItem(picker, 2))
            self.assertFalse(user.IsWindowEnabled(self.h))
            # A posted message reaches a disabled owner in a modal message loop.
            self.assertTrue(user.PostMessageW(self.h, 0x10, 0, 0))
            self.sync()
            self.assertEqual(window(self.proc.pid, "#32770"), picker)
            self.dialog(2)
            self.sync()
            self.assertTrue(user.IsWindowEnabled(self.h))
            self.assertFalse(self.path.exists())
            counts = tuple(user.GetGuiResources(int(self.proc._handle), kind) for kind in (0, 1))
            self.assertTrue(all(counts))
            samples.append(counts)
        if len(samples) >= 10:
            print(f"modal cycles={len(samples)} GDI/USER first={samples[0]} last={samples[-1]}")
            # Allow for initialization of the shell's cached picker controls.
            for first, last in zip(samples[3], samples[-1]):
                self.assertLessEqual(last, first + 12)

    def test_editor(self):
        self.launch()
        self.click(71, 189)
        self.click(840, 143)
        self.dialog(1, self.exe)
        self.dialog(6)
        wait(self.path.exists)
        self.assertIn("Fixture.exe", self.path.read_text("utf8"))
        self.click(573, 238)
        self.dialog(6)
        wait(lambda: "Напрямую" in self.path.read_text("utf8"))
        self.stop()
        self.exe.rename(self.root / "old.exe")
        shutil.copyfile(cli, self.exe)
        self.launch()
        wait(lambda: "Напрямую\t1" in self.path.read_text("utf8"))
        self.click(71, 242)
        self.click(552, 236)
        self.dialog(6)
        wait(lambda: "Только VPN\t0" in self.path.read_text("utf8"))
        self.click(71, 189)
        self.click(698, 236)
        wait(lambda: "Только VPN\t1" in self.path.read_text("utf8"))
        self.click(852, 236)
        self.dialog(6)
        wait(lambda: "Fixture.exe" not in self.path.read_text("utf8"))
        self.click(71, 295)
        self.click(71, 348)
        self.click(302, 502)
        self.dialog(1)
        report = next(self.data.glob("diagnostics-*.json"))
        self.assertIs(json.loads(report.read_bytes())["protection_verified"], False)
        self.click(71, 401)
        self.click(298, 518)
        self.dialog(6)
        wait(lambda: "\nE\t" not in self.path.read_text("utf8"))
        self.stop()

    def start_service(self, flag="--console"):
        service = cli.resolve().with_name("guard-service.exe")
        child = subprocess.Popen([service, flag, self.root], stdout=subprocess.PIPE)

        def finish():
            if child.poll() is None:
                child.terminate()
                child.wait(4)
            child.stdout.close()
        self.addCleanup(finish)
        self.assertIn(str(child.pid).encode(), child.stdout.readline())
        self.endpoint = ["--console", str(child.pid)]
        return child

    def request(self, *args, code=6):
        result = subprocess.run([cli, *self.endpoint, *args], capture_output=True,
                                env=dict(os.environ, LOCALAPPDATA=str(self.root)), timeout=6)
        self.assertEqual(result.returncode, code, result)
        if args == ("status",):
            report = json.loads(result.stdout)
            self.assertTrue(report["preview"])
            self.assertFalse(report["protection_verified"])
            self.assertIsNone(report["vpn_ready"])
            net=report["network"]
            if "revision" in report["intent"]:
                self.assertEqual(net["revision"], report["intent"]["revision"])
                self.assertGreater(net["sample_generation"], 0)
                self.assertFalse(net["doh_verified"])
                self.assertFalse(net["tun_verified"])
                self.assertFalse(net["vpn_permit"])
                self.assertLessEqual(net["vpn_rules"], report["intent"]["rules"])
                self.assertEqual(net["dns_route_match_mask"] & ~net["virtual_route_dns_mask"],0)
                self.assertIsInstance(net["dns_changed"], bool)
                for bit, field in ((1, "ipv4"), (2, "ipv6")):
                    if net["virtual_lost_mask"] & bit:
                        self.assertNotEqual(net[field], "Virtual")
                    if net["virtual_returned_mask"] & bit:
                        self.assertEqual(net[field], "Virtual")
                self.assertIn(net["ipv4"], {"Missing","Partial","Virtual","Split","Other","Unknown"})
                self.assertNotIn("https://", json.dumps(net))
            else:
                self.assertIsNone(net)
            return report["intent"]

    @unittest.skipUnless(os.environ.get("VG_NETWORK_FIXTURE"), "requires guard-runtime test executable")
    def test_network_transitions(self):
        helper = Path(os.environ["VG_NETWORK_FIXTURE"]).resolve()
        child = subprocess.Popen([helper, "--ignored", "--nocapture", "network_fixture_server"],
                                 cwd=self.root, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        def finish():
            child.stdin.close()
            try:
                child.wait(5)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                child.stdout.close()
        self.addCleanup(finish)
        self.endpoint = ["--console", str(child.pid)]
        for step, (route, lost, returned, dns, event) in enumerate([
                ("Virtual", 0, 0, False, "Initial"),
                ("Other", 3, 0, False, "Multiple"),
                ("Other", 0, 0, True, "Dns"),
                ("Virtual", 0, 3, False, "Multiple"),
                ("Unknown", 0, 0, False, "Unavailable"),
                ("Virtual", 0, 0, False, "Recovered"),
                ("Virtual", 0, 0, False, "Routes"),
                ("Virtual", 0, 0, False, "Routes"),
                ("Virtual", 0, 0, True, "Multiple"),
                ("Virtual", 0, 0, True, "Multiple")]):
            child.stdin.write(f"{step}\n".encode())
            child.stdin.flush()
            while True:
                line = child.stdout.readline()
                self.assertTrue(line, "fixture did not start")
                if f"step={step}".encode() in line:
                    break
            self.assertFalse(self.request("status")["writable"])
            if not step:
                self.launch(*self.endpoint)
            self.click(71, 348)
            self.click(302, 502)
            self.dialog(1)
            path = next(self.data.glob("diagnostics-*.json"))
            report = json.loads(path.read_bytes())
            path.unlink()
            self.assertFalse(report["protection_verified"])
            net = report["network"]
            self.assertEqual((net["ipv4"], net["ipv6"]), (route, route))
            self.assertEqual((net["virtual_lost_mask"], net["virtual_returned_mask"]), (lost, returned))
            self.assertEqual((net["dns_changed"], net["last_change"]), (dns, event))
            self.assertEqual(net["sample_generation"], step + 1)
            self.assertEqual(net["other_adapter_dns"], step == 9)
            self.assertEqual(net["virtual_pair"],
                             ["Same","Missing","Missing","Same","Missing","Same",
                              "Replaced","Split","Same","Same"][step])
            self.assertEqual(net["dns_route_match_mask"], 0 if step in (1,2,4,8) else 3)
            self.assertFalse(net["vpn_permit"])
            self.assertFalse(net["tun_verified"] or net["doh_verified"])
            expected = "Unknown" if step == 4 else "Fallback" if step >= 2 else "SecureTemplate"
            self.assertEqual(net["yandex_machine_policy"], expected)

    def test_service_network_revision(self):
        service = self.start_service()
        self.assertEqual(self.request("status")["revision"], 0)
        # Request a future revision. This must not disclose a sample from revision 0.
        open_pipe = ct.WinDLL("kernel32", use_last_error=True).CreateFileW
        open_pipe.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID,
                              wt.DWORD, wt.DWORD, wt.HANDLE]
        open_pipe.restype = wt.HANDLE
        handle = open_pipe(rf"\\.\pipe\VpnGuard.Preview.v1.{service.pid}",
                           0x100083, 0, None, 3, 0x110000, None)
        if handle == wt.HANDLE(-1).value:
            raise ct.WinError(ct.get_last_error())
        fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
        with os.fdopen(fd, "r+b", buffering=0) as pipe:
            pipe.write(b"VGI1" + bytes([10, 0, 0, 0]) + (1).to_bytes(8, "little"))
            self.assertEqual(pipe.read(28)[:5], b"VGR1" + bytes([4]))
        self.assertFalse((self.root / "journal.vg").exists())
        self.launch(*self.endpoint)
        self.click(71, 348)
        self.click(302, 502)
        self.dialog(1)
        report = json.loads(next(self.data.glob("diagnostics-*.json")).read_bytes())
        self.assertFalse(report["network"]["tun_verified"])
        self.assertFalse(report["network"]["doh_verified"])
        net = report["network"]
        if net["last_change"] == "Unavailable":
            # A failed or interrupted sample must invalidate every path together.
            self.assertEqual((net["selected_wifi"], net["ipv4"], net["ipv6"]),
                             ("Unknown", "Unknown", "Unknown"))
            self.assertEqual(net["dns_route_match_mask"], 0)
            self.assertFalse(net["vpn_permit"] or report["protection_verified"])
        else:
            self.assertEqual(net["selected_wifi"], "Unset")
        self.stop()

    def test_vpn_review_is_read_only(self):
        service = self.start_service()
        self.launch(*self.endpoint)
        path=Path(os.environ["SystemRoot"]) / "System32" / "curl.exe"
        self.click(71,189)
        self.click(840,143)
        self.dialog(1,path)
        self.dialog(6)
        wait(self.path.exists)
        self.click(71,348)
        self.click(811,503)
        self.assertIn("В «Служба» проверьте число правил", self.dialog_text())
        self.dialog(1)
        self.assertFalse((self.root / "journal.vg").exists())
        self.click(73,459)
        self.click(342,305)
        self.dialog(6)
        journal=self.root / "journal.vg"
        wait(journal.exists)
        # A file exists before the async save returns. Do not lose the
        # next click to the modal input guard or resend any command.
        def action_finished():
            ready = ct.c_size_t()
            return (user.SendMessageTimeoutW(self.h, 0x8056, 0, 0, 2, 3000, ct.byref(ready))
                    and ready.value == 1)
        wait(action_finished)
        original=journal.read_bytes()
        self.click(71,348)
        self.click(811,503)
        detail = self.dialog_text()
        self.assertIn("Допуск через TUN закрыт", detail)
        self.assertIn("нет подтверждения WFP", detail)
        self.dialog(1)
        result=subprocess.run([cli,*self.endpoint,"vpn-review","1",str(path)],capture_output=True,timeout=15)
        self.assertEqual(result.returncode,6,result)
        review=json.loads(result.stdout)
        if review["network"]["last_change"] == "Unavailable":
            self.assertIn("NETWORK_UNAVAILABLE", review["missing"])
            self.assertEqual(review["network"]["ipv4"], "Unknown")
            self.assertEqual(review["network"]["ipv6"], "Unknown")
        self.assertTrue(review["image_matches"])
        self.assertIn(review["device"],["Unknown","Named","Absent","Conflict"])
        self.assertIsInstance(review["process_candidate"],bool)
        self.request("lab-driver-reset","1",str(path),code=2)
        self.assertIsNone(review["wfp_block"])
        self.assertFalse(review["vpn_permit"])
        self.assertEqual(review["network"]["vpn_rules"],1)
        self.assertIn("DRIVER_PROOF_MISSING",review["missing"])
        self.request("vpn-review","0",str(path),code=2)
        self.request("vpn-review","2",str(path),code=4)
        self.request("vpn-review","1",str(path.with_name("cmd.exe")),code=6)
        self.assertEqual(journal.read_bytes(),original)
        self.stop()
        service.terminate()
        service.wait(4)
        self.request("vpn-review","1",str(path),code=7)
        self.start_service()
        after = subprocess.run([cli,*self.endpoint,"vpn-review","1",str(path)],
                               capture_output=True,timeout=15)
        self.assertEqual(after.returncode,6,after)
        restored = json.loads(after.stdout)
        self.assertTrue(restored["image_matches"])
        self.assertFalse(restored["vpn_permit"])
        self.assertIsNone(restored["wfp_block"])
        self.assertEqual(journal.read_bytes(),original)

    def test_normal_package(self):
        service = cli.resolve().with_name("guard-service.exe")
        self.assertEqual(subprocess.run([service, "--lab-wfp"],capture_output=True,timeout=5).returncode,2)
        for exe in (service,gui,cli):
            b=exe.read_bytes()
            for marker in (b"--lab-wfp", b"lab-driver-reset", b"VGTC2", b"VGOL1...", b"VGT2", b"VGR2", b"VPN Guard: laboratory DNS"):
                self.assertFalse(marker in b,marker.decode())

    def test_dns_preview(self):
        class GuiThreadInfo(ct.Structure):
            _fields_ = [("size", wt.DWORD), ("flags", wt.DWORD),
                        ("active", wt.HWND), ("focus", wt.HWND),
                        ("other", wt.HWND * 4), ("caret", wt.RECT)]

        self.start_service()
        self.launch(*self.endpoint)
        self.click(330,544)
        h = wait(lambda: window(self.proc.pid, "#32770"))
        def item(i):
            return wait(lambda: user.GetDlgItem(h,i))
        def push(i):
            self.assertTrue(user.PostMessageW(item(i),0xf5,0,0))
        def focus():
            info = GuiThreadInfo()
            info.size = ct.sizeof(info)
            self.assertTrue(user.GetGUIThreadInfo(user.GetWindowThreadProcessId(h,None),ct.byref(info)))
            return user.GetDlgCtrlID(info.focus) if info.focus else None
        def status():
            buf=ct.create_unicode_buffer(512)
            out=ct.c_size_t()
            self.assertTrue(user.SendMessageTimeoutW(item(302),0xD,len(buf),ct.addressof(buf),2,3000,ct.byref(out)))
            return buf.value
        push(501)
        wait(lambda:user.IsWindowVisible(item(214)))
        push(214)
        wait(lambda:user.IsWindowVisible(item(215)))
        self.assertIn("Команды службы недоступны",status())
        self.assertEqual(focus(),114)
        if os.environ.get("VG_DNS_SNAP"):
            subprocess.run(["powershell.exe","-NoProfile","-File",os.environ["VG_DNS_SNAP"],
                            str(h),str(self.proc.pid),str(gui.resolve().parent.with_suffix(".preview.png"))],check=True)
        for i in range(215,220):
            self.assertTrue(user.IsWindowVisible(item(i)))
            self.assertFalse(user.IsWindowEnabled(item(i)),i)
            # Even a direct WM_COMMAND must not reach the service.
            out=ct.c_size_t()
            self.assertTrue(user.SendMessageTimeoutW(h,0x111,i,item(i),2,3000,ct.byref(out)))
            self.assertIn("Предпросмотр", status())
            self.assertNotIn("Защита подтверждена", status())
        push(220)
        wait(lambda:user.IsWindowVisible(item(214)))
        self.assertEqual(focus(),214)
        self.assertIn("Защита не подтверждена",status())
        self.assertFalse((self.root/"journal.vg").exists())
        self.request("status")
        self.dialog(2)
        self.stop()

    def test_tcp_profile_local_only(self):
        service = self.start_service()
        self.launch(*self.endpoint)
        self.click(73,403)
        self.click(621,520)
        h = wait(lambda: window(self.proc.pid, "#32770"))
        def item(i):
            return wait(lambda: user.GetDlgItem(h,i))
        # Only the main canvas uses hit coordinates. The native profile has IDs.
        pages = ((100,101,102,150,151,152,153,154), (106,107,108,109,110),
                 (103,104,105,111,112), (206,203,204,205,207))
        def push(i):
            button=item(i)
            self.assertTrue(user.IsWindowVisible(button) and user.IsWindowEnabled(button),i)
            self.assertTrue(user.PostMessageW(button,0xF5,0,0))  # BM_CLICK, may open a modal
        def page(index):
            push(500+index)
            wait(lambda: user.IsWindowVisible(item(pages[index][0])))
            bounds,origin = wt.RECT(),wt.POINT()
            self.assertTrue(user.GetClientRect(wt.HWND(h),ct.byref(bounds)))
            self.assertTrue(user.ClientToScreen(wt.HWND(h),ct.byref(origin)))
            for n,controls in enumerate(pages):
                for i in controls:
                    self.assertEqual(bool(user.IsWindowVisible(item(i))),n==index,i)
            for i in (*range(500,504),201,202,2,302,*pages[index]):
                rect = wt.RECT()
                self.assertTrue(user.IsWindowVisible(item(i)),i)
                self.assertEqual(bool(user.IsWindowEnabled(item(i))),i not in pages[3],i)
                self.assertTrue(user.GetWindowRect(wt.HWND(item(i)),ct.byref(rect)))
                self.assertTrue(0 <= rect.left-origin.x < rect.right-origin.x <= bounds.right,i)
                self.assertTrue(0 <= rect.top-origin.y < rect.bottom-origin.y <= bounds.bottom,i)
        for step in range(3):
            push(504)
            wait(lambda: user.IsWindowVisible(item(pages[step+1][0])))
        self.assertFalse(user.IsWindowVisible(item(504)))
        self.assertFalse((self.data/"tcp-profile.txt").exists())
        def field(i,value):
            self.assertTrue(user.IsWindowVisible(item(100+i)),i)
            buf=ct.create_unicode_buffer(value)
            out=ct.c_size_t()
            self.assertTrue(user.SendMessageTimeoutW(item(100+i),0xC,0,ct.addressof(buf),2,3000,ct.byref(out)))
        def read(i):
            buf=ct.create_unicode_buffer(256)
            out=ct.c_size_t()
            self.assertTrue(user.SendMessageTimeoutW(item(i),0xD,len(buf),ct.addressof(buf),2,3000,ct.byref(out)))
            return buf.value
        paths=[str(Path(os.environ["SystemRoot"])/"System32"/name) for name in ("curl.exe","cmd.exe","cmd.exe")]
        values=paths+["11"*32,"22"*32,"22"*32,"93.184.216.34:443","1","2",
                      "11223344-5566-7788-99aa-bbccddeeff00","89abcdef-0123-4567-89ab-cdef01234567","33"*32,"44"*32]
        for n,controls in enumerate(pages):
            page(n)
            for i in controls:
                if 100 <= i <= 112:
                    field(i-100,values[i-100])
        page(0)
        push(153)
        wait(lambda: window(self.proc.pid,"#32770") not in (None,h))
        self.assertIn("Поиск компонентов VPN",self.dialog_text())
        self.dialog(1)
        self.assertEqual(read(101),values[1])
        self.assertEqual(read(106),values[6])
        self.assertFalse((self.data/"tcp-profile.txt").exists())
        dest=self.data/"tcp-profile.txt"
        push(201)
        wait(dest.exists)
        self.sync()
        data=dest.read_bytes()
        self.assertIn(b"93.184.216.34:443",data)
        push(202)
        wait(lambda: window(self.proc.pid,"#32770") not in (None,h))
        detail=self.dialog_text()
        self.dialog(1)
        self.assertIn(values[6],detail)
        self.assertIn("не подтверждает защиту",detail)
        self.assertIn("Создатель TUN",detail)
        self.assertIn(values[9],detail)
        self.assertIn(values[10],detail)
        self.assertIn("44"*32,detail)
        def preview():
            push(202)
            wait(lambda: window(self.proc.pid,"#32770") not in (None,h))
            text = self.dialog_text()
            self.dialog(1)
            return text
        page(1)
        field(7,"3")
        self.assertIn("Поля редактируются",read(302))
        self.assertIn("сохраните эти поля",preview())
        field(7,values[7])
        # Replace the saved profile and then simulate a stale file ID.
        dest.write_bytes(data.replace(b":443",b":444"))
        self.assertIn("сохраните эти поля",preview())
        rows=data.splitlines(keepends=True)
        rows[-1]=b"0"*112+b"\n"
        dest.write_bytes(b"".join(rows))
        self.assertIn("EXE изменился",preview())
        dest.write_bytes(data)
        # Even a direct command cannot use machine approval from a preview.
        page(3)
        self.assertTrue(user.PostMessageW(h,0x111,204,item(204)))
        wait(lambda: "Предпросмотр" in read(302))
        page(1)
        field(6,"https://invalid.test/secret")
        push(201)
        wait(lambda: "IP:порт" in read(302))
        self.assertEqual(dest.read_bytes(),data)
        field(7,"4")
        # Cancel without saving a valid edit.
        push(2)
        wait(lambda: window(self.proc.pid,"#32770") is None)
        self.assertEqual(dest.read_bytes(),data)
        self.sync()
        self.click(621,520)
        h=wait(lambda: window(self.proc.pid,"#32770"))
        page(1)
        self.assertEqual(read(106),values[6])
        push(2)
        self.assertFalse((self.root/"journal.vg").exists())
        self.assertIsNone(service.poll())

    def test_lost_preview_does_not_blame_draft(self):
        service = self.start_service()
        self.launch(*self.endpoint)
        self.click(71,348)
        self.click(811,503)
        self.assertIn("один допустимый EXE", self.dialog_text())
        self.dialog(1)
        service.terminate()
        service.wait(4)
        self.click(811,503)
        text = self.dialog_text()
        self.assertIn("предпросмотр", text.lower())
        self.assertIn("Состояние запрета неизвестно", text)
        self.assertNotIn("один допустимый EXE", text)
        self.assertNotIn("Проверить установку", text)
        self.dialog(1)
        self.assertFalse(self.path.exists())

    def dialog_text(self):
        h = wait(lambda: window(self.proc.pid, "#32770"))
        text = ct.create_unicode_buffer(2048)
        label = wait(lambda: user.GetDlgItem(h, 65535) or user.GetDlgItem(h, -1))
        value = ct.c_size_t()
        user.SendMessageTimeoutW(label, 0xD, len(text), ct.addressof(text), 2, 3000, ct.byref(value))
        return text.value

    def test_install_readiness_no_write(self):
        self.launch()
        self.click(73,459)
        self.click(835,123)
        text = self.dialog_text()
        self.assertIn("Проверка установки", text)
        self.assertIn("без изменений", text)
        self.assertRegex(text, "Проверка (не )?пройдена")
        self.assertIn("не подтверждает защиту VPN", text)
        self.assertIn("Запись правил в журнал не меняет трафик", text)
        self.dialog(1)
        self.assertFalse(self.path.exists())

    def test_service_lifecycle(self):
        self.data.mkdir()
        original = self.path
        original.write_bytes(b"existing-user-data")
        service = self.start_service()
        self.assertEqual(self.request("status")["revision"], 0)
        self.launch(*self.endpoint)
        self.click(71, 189)
        self.click(840, 143)
        self.dialog(1, self.exe)
        self.dialog(6)
        wait(self.path.exists)
        self.click(73, 459)
        self.click(342, 305)
        self.dialog(6)
        journal = self.root / "journal.vg"
        wait(journal.exists)
        before = journal.read_bytes()
        self.assertNotIn(b"Fixture", before)
        self.assertEqual(self.request("status")["rules"], 1)
        status=subprocess.run([cli,*self.endpoint,"status"],capture_output=True,timeout=6)
        self.assertEqual(json.loads(status.stdout)["network"]["vpn_rules"],1)
        self.request("save", "0", code=4)
        self.request("apply", "1", code=6)
        for action in ("install", "check", "remove", "empty"):
            self.request("lab-deny-" + action, "1", code=2)
            self.request("vpn-lock-" + action, "1", r"C:\Windows\System32\curl.exe", code=3)
            self.request("block-" + action, "1", r"C:\Windows\System32\curl.exe", code=3)
        self.assertEqual(journal.read_bytes(), before)
        self.click(539, 305)
        self.dialog(6)
        wait(lambda: journal.read_bytes() != before)
        revoked = self.request("status")
        self.assertEqual(revoked["rules"], 0)
        self.assertTrue(revoked["recoverable"])
        empty_journal = journal.read_bytes()
        self.click(686, 305)
        self.dialog(6)
        wait(lambda: journal.read_bytes() != empty_journal)
        self.sync()
        self.assertEqual(self.request("status")["revision"], 3)
        self.assertFalse(self.request("status")["applied"])
        self.stop()
        self.assertIsNone(service.poll())
        service.terminate()
        service.wait(4)
        self.request("status", code=7)
        reader = self.start_service("--read-only")
        restored = self.request("status")
        self.assertEqual((restored["revision"], restored["rules"]), (3, 1))
        self.assertFalse(restored["writable"])
        self.request("revoke", "3", code=3)
        reader.terminate()
        reader.wait(4)
        journal.write_bytes(b"broken")
        self.start_service()
        self.request("status", code=8)
        self.request("save", "0", code=8)
        self.assertEqual(journal.read_bytes(), b"broken")
        self.assertEqual(original.read_bytes(), b"existing-user-data")

    def test_preview_launcher(self):
        child = subprocess.Popen([cli, "preview"], env=dict(os.environ, LOCALAPPDATA=str(self.root)),
                                 stdout=subprocess.PIPE)
        try:
            line = child.stdout.readline().decode("ascii").split()
            self.assertEqual(line[0], "preview")
            service, gui_pid = map(int, line[1:])
            self.endpoint = ["--console", str(service)]
            h = wait(lambda: window(gui_pid, "VpnGuardDashboard"))
            self.assertTrue(self.request("status")["writable"])
            user.PostMessageW(h, 0x10, 0, 0)
            self.assertEqual(child.wait(6), 0)
            self.request("status", code=7)
            self.assertFalse(self.data.exists())
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(4)
            child.stdout.close()

    def test_isolated_channel_and_outage(self):
        service = self.start_service()
        # A partial frame on our own temporary endpoint never creates a journal.
        # Generic write also requests CREATE_PIPE_INSTANCE. Use only the client's
        # data and attribute permissions, with identification-only impersonation.
        open_pipe = ct.WinDLL("kernel32", use_last_error=True).CreateFileW
        open_pipe.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID,
                              wt.DWORD, wt.DWORD, wt.HANDLE]
        open_pipe.restype = wt.HANDLE
        handle = open_pipe(rf"\\.\pipe\VpnGuard.Preview.v1.{service.pid}",
                           0x100083, 0, None, 3, 0x110000, None)
        if handle == wt.HANDLE(-1).value:
            raise ct.WinError(ct.get_last_error())
        fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
        with os.fdopen(fd, "r+b", buffering=0) as pipe:
            pipe.write(b"VGI1")
            denial = pipe.read(18)
            self.assertEqual(denial[:5], b"VGR1\x02")
        self.assertFalse((self.root / "journal.vg").exists())
        self.assertEqual(self.request("status")["revision"], 0)
        # Reject a second writer in the same preview directory.
        busy = subprocess.run([cli.resolve().with_name("guard-service.exe"), "--console",
                               self.root], timeout=5, capture_output=True)
        self.assertEqual(busy.returncode, 8)
        self.launch(*self.endpoint)
        self.click(73, 459)
        service.terminate()
        service.wait(4)
        self.click(518, 520)
        self.click(550, 310)
        self.dialog(1)
        self.assertFalse((self.root / "journal.vg").exists())
        self.stop()


if __name__ == "__main__":
    gui, cli = map(Path, sys.argv[1:3])
    unittest.main(argv=[sys.argv[0], *sys.argv[3:]], verbosity=2)
