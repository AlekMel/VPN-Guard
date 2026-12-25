# SPDX-License-Identifier: GPL-3.0-only
"""Isolated Windows x64 runner for test_local_draft.py. Never switch desktops."""
import ctypes as c
from ctypes import wintypes as w
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import uuid
import _winapi

import test_desktop as t


class Startup(c.Structure):
    _fields_ = [('size', w.DWORD), ('reserved', w.LPWSTR), ('desktop', w.LPWSTR),
                ('title', w.LPWSTR), ('rest', c.c_byte * 72)]


class Process(c.Structure):
    _fields_ = [('process', w.HANDLE), ('thread', w.HANDLE),
                ('pid', w.DWORD), ('tid', w.DWORD)]


def launch(self):
    info, proc = Startup(), Process()
    info.size = c.sizeof(info)
    assert info.size == 104 and t.gui.is_file()
    info.desktop = name
    env = dict(os.environ, LOCALAPPDATA=str(self.root))
    block = c.create_unicode_buffer(''.join(f'{k}={env[k]}\0' for k in sorted(env, key=str.upper)) + '\0')
    exe = str(t.gui.resolve())
    if not c.windll.kernel32.CreateProcessW(exe, c.create_unicode_buffer(f'"{exe}"'),
                                           None, None, False, 0x400, block, None,
                                           c.byref(info), c.byref(proc)):
        raise c.WinError()
    _winapi.CloseHandle(proc.thread)
    self.proc = proc
    self.h = None
    self.addCleanup(self.stop)
    self.h = t.wait(lambda: t.window(proc.pid, 'VpnGuardDashboard'))
    self.sync()


def stop(self):
    p = self.proc
    if p.process:
        try:
            if self.h:
                t.user.PostMessageW(self.h, 0x10, 0, 0)
            if _winapi.WaitForSingleObject(p.process, 4000):
                _winapi.TerminateProcess(p.process, 1)
                _winapi.WaitForSingleObject(p.process, 4000)
                raise AssertionError('private GUI did not close')
            assert _winapi.GetExitCodeProcess(p.process) == 0
        finally:
            _winapi.CloseHandle(p.process)
            p.process = None


if __name__ == '__main__':
    assert __debug__ and sys.maxsize > 2**32
    name = 'draft-' + uuid.uuid4().hex
    t.user.CreateDesktopW.restype = w.HANDLE
    desk = t.user.CreateDesktopW(name, None, None, 0, 0x1ff, None)
    if not desk or not t.user.SetThreadDesktop(w.HANDLE(desk)):
        raise c.WinError()
    tempfile.tempdir = str(Path('work').resolve())
    os.environ.pop('VG_DRAFT_SNAP', None)
    t.Desktop.launch = launch
    t.Desktop.stop = stop
    runpy.run_path('tools/test_local_draft.py', run_name='__main__')
