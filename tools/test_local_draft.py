# SPDX-License-Identifier: GPL-3.0-only
# Run from repo root with unpacked folder name under work/ and the audited Xray EXE.
from pathlib import Path
import ctypes as ct,sys,subprocess,shutil,os,time,tempfile,hashlib
sys.path.insert(0,"tools")
import test_desktop as t
folder=Path('work')/sys.argv[1]
t.gui=folder/'VPN Guard.exe'
t.cli=folder/'guard-cli.exe'
d=t.Desktop()
d.setUp()
def shot(name,main=False):
    if not os.environ.get('VG_DRAFT_SNAP'):return
    time.sleep(.35)
    win=d.h if main else t.window(d.proc.pid,'#32770')
    subprocess.run(["powershell.exe","-NoProfile","-File",os.environ["VG_DRAFT_SNAP"],str(win),str(d.proc.pid),str(Path("work",sys.argv[1]+"-"+name+".png").resolve())],check=True)
try:
    d.launch()
    shot("overview",True)
    d.click(330,544)
    h=t.wait(lambda:t.window(d.proc.pid,'#32770'))
    print('DPI',t.user.GetDpiForWindow(t.wt.HWND(h)))
    u=t.user
    def click(i): assert u.PostMessageW(u.GetDlgItem(h,i),0xf5,0,0)
    def value(hwnd,text=None):
        buf=ct.create_unicode_buffer(2048)
        if text is not None:buf.value=str(text)
        v=ct.c_size_t()
        assert u.SendMessageTimeoutW(hwnd,0xd if text is None else 0xc,len(buf) if text is None else 0,ct.addressof(buf),2,3000,ct.byref(v))
        return buf.value
    def read(i):return value(u.GetDlgItem(h,i))
    def choose(root):
        click(154)
        browser=t.wait(lambda:t.window(d.proc.pid,"#32770") if t.window(d.proc.pid,"#32770") not in (None,h) else None)
        edits=[]
        @t.enum_callback
        def visit(hwnd,_):
            name=ct.create_unicode_buffer(256)
            u.GetClassNameW(hwnd,name,len(name))
            if name.value=='Edit':edits.append(hwnd)
            return True
        time.sleep(.25)
        u.EnumChildWindows(browser,visit,0)
        assert edits
        value(edits[0],root)
        time.sleep(.1)
        d.dialog(1)
        t.wait(lambda:t.window(d.proc.pid,"#32770") not in (None,h) or read(302).startswith(("Xray","Проверка прервана")))

        if t.window(d.proc.pid,"#32770")==h:raise RuntimeError('no message')
        return d.dialog_text()
    def count(i):
        v=ct.c_size_t()
        assert u.SendMessageTimeoutW(u.GetDlgItem(h,i),0x146,0,0,2,3000,ct.byref(v))
        return v.value
    def modal():
        t.wait(lambda:t.window(d.proc.pid,'#32770') not in (None,h))
    def restart():
        click(2)
        t.wait(lambda:t.window(d.proc.pid,'#32770') is None)
        d.stop()
        d.launch()
        d.click(330,544)
        return t.wait(lambda:t.window(d.proc.pid,'#32770'))
    partial=d.data/'tcp-incomplete.txt'
    complete=d.data/'tcp-profile.txt'
    app=Path(os.environ['SystemRoot'])/'System32'/'curl.exe'
    src=Path(sys.argv[2])
    assert hashlib.sha256(src.read_bytes()).hexdigest()=='ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb'
    with tempfile.TemporaryDirectory(dir=Path('work').resolve(),prefix='draft-') as tmp:
        target=Path(tmp)/'xray.exe'
        shutil.copyfile(src,target)
        time.sleep(.6)
        mode=os.getenv('VG_DRAFT_ADAPTER')
        assert mode in (None,'manual','edit','hold')
        if mode:
            # Search intentionally excludes fixtures under user directories.
            value(u.GetDlgItem(h,100),app)
            value(u.GetDlgItem(h,101),target)
        else:
            click(150);modal();d.dialog(1,app)
            t.wait(lambda:read(100).lower()==str(app).lower())
            assert 'отсутствует' in choose(tmp)
            d.dialog(7)
            assert not read(101) and not partial.exists()
            assert '26.12.22' in choose(tmp)
            d.dialog(6)
            t.wait(lambda:read(101)==str(target))
        click(501)
        t.wait(lambda:u.IsWindowVisible(u.GetDlgItem(h,209)))
        click(214)
        t.wait(lambda:u.IsWindowVisible(u.GetDlgItem(h,215)))
        click(215)
        t.wait(lambda:'Нет свежего ответа DNS' in read(302))
        shot('dns')
        click(219)
        time.sleep(.45)
        assert not read(108) and not read(112)
        click(220)
        t.wait(lambda:u.IsWindowVisible(u.GetDlgItem(h,209)))
        # Record terminal states only. WM_SETTEXT for the two edits is sequential.
        import re
        started=time.monotonic()
        stale='Сеть изменилась или проверка недоступна.'
        def phase(name, probe):
            begin=time.monotonic()
            try:
                return t.wait(probe)
            except AssertionError:
                print('adapter failed',name,'profile visible',bool(u.IsWindowVisible(h)),
                      'modal',t.window(d.proc.pid,'#32770') not in (None,h),flush=True)
                raise
            finally:
                now=time.monotonic()
                print(f'adapter {name} {now-begin:.3f}s total {now-started:.3f}s',flush=True)
        def pair_fields():
            return read(109), read(110)
        def ready():
            s=read(302)
            if s.startswith(('Доступны только','Выберите физический')):
                return 'ready'
            if s.startswith(('Нет доступного','Совпадают ')):
                return 'missing'
            if stale in s:
                return 'invalidated'
        def prompt():
            popup=t.window(d.proc.pid,'#32770')
            if popup not in (None,h) and u.GetDlgItem(popup,6):
                return 'confirm'
            if stale in read(302):
                return 'invalidated'
            if read(302).startswith('Выберите физический') and count(210)==count(211)==0:
                return 'list reset before prompt'
        def outcome():
            s=read(302)
            if s.startswith('GUID вставлены'):
                return 'inserted'
            if stale in s:
                return 'recheck rejected'
        assert pair_fields()==('','')
        click(209)
        result=phase('load',ready)
        if result=='ready':
            # Cover at least one 500 ms poll, as in the original ZIP test.
            time.sleep(.9)
            if stale in read(302):
                result='invalidated before selection'
            else:
                for i in [210,211]:
                    v=ct.c_size_t()
                    assert u.SendMessageTimeoutW(u.GetDlgItem(h,i),0x14e,0,0,2,3000,ct.byref(v))
                    if v.value!=0:
                        assert stale in read(302) or phase('invalidation',lambda:stale in read(302))
                        result='invalidated during selection'
                        break
                else:
                    click(212)
                    result=phase('open confirmation',prompt)
        if result=='confirm':
            approved=re.findall(r'(?im)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\r?$',d.dialog_text())
            assert len(approved)==2 and approved[0]!=approved[1]
            if mode=='hold':
                time.sleep(5.2)  # User reading time is outside the exchange deadline.
            if mode=='edit':
                # Change this profile only, while its question is still open.
                value(u.GetDlgItem(h,107),'7')
            phase('close confirmation',lambda:d.dialog(6) or True)
            result=phase('recheck',outcome)
            if result=='inserted':
                assert pair_fields()==tuple(g.strip() for g in approved)
        if result!='inserted':
            assert pair_fields()==('','')
        print('adapter outcome',result,flush=True)
        if mode=='edit':
            assert result=='recheck rejected' and read(107)=='7'
        elif mode:
            assert result=='inserted', 'positive adapter control not completed'
        inputs=[read(i) for i in range(100,113)]
        assert all(not inputs[i] for i in (2,3,4,5,6,7,8,11,12) if not (i==7 and mode=='edit'))
        click(201)
        t.wait(partial.exists)
        raw=partial.read_bytes()
        assert not complete.exists()
        t.wait(lambda:'Сохранён локальный' in read(302))
        click(503)
        t.wait(lambda:u.IsWindowVisible(u.GetDlgItem(h,203)))
        u.PostMessageW(h,0x111,203,0)
        t.wait(lambda:'Неполный локальный' in read(302))
        assert not (d.data/'tcp-operation.txt').exists()
        h=restart()
        time.sleep(.8)
        print('reopened',read(302))
        t.wait(lambda:'Локальный черновик' in read(302))
        assert [read(i) for i in range(100,113)]==inputs
        shot('reopened')
        class GuiInfo(ct.Structure):
            _fields_ = [('size', t.wt.DWORD), ('flags', t.wt.DWORD),
                        *[(key,t.wt.HWND) for key in ('active','focus','capture','menu','move','caret')],
                        ('rect', t.wt.RECT)]
        def focus():
            state=GuiInfo()
            state.size=ct.sizeof(state)
            thread=u.GetWindowThreadProcessId(h,None)
            assert thread and u.GetGUIThreadInfo(thread,ct.byref(state))
            return state.focus
        for button, expected in [(None,202),(500,102),(501,106),(502,103)]:
            click(202)
            modal()
            summary=t.window(d.proc.pid,'#32770')
            t.wait(lambda:u.GetDlgItem(summary,601))
            rows=[value(u.GetDlgItem(summary,k)) for k in (610,611,612)]
            notes=value(u.GetDlgItem(summary,601))
            assert 'Виртуальный адаптер' in rows[0] and 'Профиль DNS' in rows[1], rows
            assert 'Сертификат транспорта' in rows[2] and 'подпис' in notes.lower(), notes
            if button is None:
                shot('remaining')
                target_focus=t.wait(lambda:focus() if u.IsChild(summary,focus()) else None)
                assert u.PostMessageW(target_focus,0x100,27,1)
            else:
                assert u.PostMessageW(u.GetDlgItem(summary,button),0xf5,0,0)
            t.wait(lambda:not u.IsWindow(summary) and focus()==u.GetDlgItem(h,expected))
            assert [read(i) for i in range(100,113)]==inputs
            assert partial.read_bytes()==raw and not complete.exists()
            print('details',button,'focus',expected,'13 fields unchanged')
        click(500)
        value(u.GetDlgItem(h,101),'')
        other=Path(tmp)/'other.exe'
        shutil.copyfile(target,other)
        target.rename(Path(tmp)/'old.exe')
        other.rename(target)
        h=restart()
        t.wait(lambda:'EXE изменился' in read(302))
        assert read(101)==str(target) and partial.read_bytes()==raw
        click(201);modal();d.dialog(7)
        assert partial.read_bytes()==raw
        # A separate full local fixture must neither disappear nor be edited.
        rows=[str(app)]*3+['11'*32]*3+['93.184.216.34:443','1','2',
            '11223344-5566-7788-99aa-bbccddeeff00','89abcdef-0123-4567-89ab-cdef01234567','33'*32,'44'*32]
        full=('VPN-GUARD-TCP-1\n'+'\n'.join(rows+['0'*112]*3)+'\n').encode()
        complete.write_bytes(full)
        h=restart()
        time.sleep(.8)
        assert read(101)==str(app)
        click(213);modal();d.dialog(7)
        assert read(101)==str(app)
        click(213);modal();d.dialog(6)
        t.wait(lambda:'EXE изменился' in read(302))
        assert read(101)==str(target)
        click(201);modal();d.dialog(6)
        t.wait(lambda:'Сохранён локальный' in read(302))
        assert complete.read_bytes()==full and partial.read_bytes()!=raw
        print('full fixture unchanged')
        complete.rename(d.data/'full.fixture')
        partial.write_bytes(raw[:-6])
        h=restart()
        time.sleep(.6)
        print('corrupt',read(302))
        assert 'tcp-incomplete.txt' in read(302) and not read(100) and not read(101)
        value(u.GetDlgItem(h,100),str(app))
        click(201)
        t.wait(lambda:'tcp-incomplete.txt' in read(302))
        assert partial.read_bytes()==raw[:-6] and not complete.exists()
        print('unchanged after damage and refused overwrite')
        click(2)
        t.wait(lambda:t.window(d.proc.pid,'#32770') is None)
finally:
    d.doCleanups()
