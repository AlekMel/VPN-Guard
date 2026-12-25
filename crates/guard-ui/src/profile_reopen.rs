// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in Windows test. Names of two signed local controls are supplied by the tester.
//! Their contents are read only. Never execute, replace or write either original.
use super::*;

#[test]
#[ignore = "private desktop, two locally signed controls and one unsigned control"]
fn reopen_certificates() {
    const ENV: &str = "VG_CERT_SESSION";
    if let Ok(value) = std::env::var(ENV) {
        let key = value.parse::<u128>().unwrap();
        let name = w(&format!("vg-cert-{key}"));
        let root = std::env::current_dir().unwrap();
        assert_eq!(
            root.file_name().unwrap().to_str().unwrap(),
            format!("cert-shot-{key}")
        );
        assert_eq!(root.as_os_str(), std::env::var_os("LOCALAPPDATA").unwrap());
        // SAFETY: user mode. Only the unique desktop held by the parent for this run.
        let desk = unsafe { OpenDesktopW(name.as_ptr(), 0, 0, 0xc3) };
        assert_ne!(desk, 0);
        std::thread::spawn(move || {
            // SAFETY: user mode. New UI thread without windows or hooks.
            assert_ne!(unsafe { SetThreadDesktop(desk) }, 0);
            assert!(!machine());
            let h = open_preview();
            let phase = std::env::var("VG_CERT_PHASE").unwrap();
            if phase == "edit" {
                set(h, 103, &"ab".repeat(32));
                click(h, 201);
                assert_eq!(load().unwrap().unwrap().0[3], "ab".repeat(32));
                close(h);
            } else if phase == "save" {
                let mut v = fields(h).unwrap();
                for (i, key) in ["A", "B", "B"].iter().enumerate() {
                    v[i] = std::env::var(format!("VG_CERT_PATH_{key}")).unwrap();
                    v[i + 3] = std::env::var(format!("VG_CERT_PIN_{key}")).unwrap();
                    assert!(hash(&v[i + 3]).is_some());
                }
                v[6] = "93.184.216.34:443".into();
                v[7] = "1".into();
                v[8] = "2".into();
                v[9] = "11223344-5566-7788-99aa-bbccddeeff00".into();
                v[10] = "89abcdef-0123-4567-89ab-cdef01234567".into();
                v[11] = "33".repeat(32);
                v[12] = "44".repeat(32);
                parse(&v, [1; 32]).unwrap();
                for (i, s) in v.iter().enumerate() {
                    set(h, 100 + i as i32, s);
                }
                click(h, 201);
                assert_eq!(load().unwrap().unwrap().0, v);
                close(h);
                check(open_preview(), "совпали", 10);
            } else {
                let (expected, shot) = match phase.as_str() {
                    "same" => ("совпали", 11),
                    "replaced" => ("EXE изменился", 12),
                    "content" => ("EXE изменился", 16),
                    "missing" => ("недоступен", 13),
                    "unsigned" => ("Подпись отсутствует", 14),
                    "manual" => ("отличается", 15),
                    _ => panic!(),
                };
                check(h, expected, shot);
            }
        })
        .join()
        .unwrap();
        return;
    }
    let key = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = w(&format!("vg-cert-{key}"));
    let root = std::env::current_dir()
        .unwrap()
        .join(format!("cert-shot-{key}"));
    fs::create_dir(&root).unwrap();
    // SAFETY: user mode. No switch right. Hold desktop until children exit.
    let desk = unsafe { CreateDesktopW(name.as_ptr(), null(), null(), 0, 0xc3, null()) };
    assert_ne!(desk, 0);
    let run = |phase: &str| {
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ui::tcp::capture::reopen::reopen_certificates",
                "--ignored",
                "--nocapture",
            ])
            .env("LOCALAPPDATA", &root)
            .env(ENV, key.to_string())
            .env("VG_CERT_PHASE", phase)
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(status.success(), "{phase}");
    };
    run("save");
    let path = root.join("VpnGuard/tcp-profile.txt");
    let saved = fs::read_to_string(&path).unwrap();
    let rows: Vec<_> = saved.lines().collect();
    assert_eq!(rows.len(), 17);
    run("same");
    run("edit");
    run("manual");
    for phase in ["replaced", "content", "missing", "unsigned"] {
        let mut fixture = rows.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        match phase {
            // Simulate prior file identity at the identical path, with the same signer.
            "replaced" => fixture[14].replace_range(16..48, &"0".repeat(32)),
            "content" => fixture[14].replace_range(48..112, &"0".repeat(64)),
            "missing" => fixture[1] = format!(r"C:\Program Files\Missing-{key}.exe"),
            "unsigned" => fixture[1] = std::env::var("VG_CERT_UNSIGNED").unwrap(),
            _ => unreachable!(),
        }
        fs::write(&path, format!("{}\n", fixture.join("\n"))).unwrap();
        run(phase);
    }
    // SAFETY: user mode. No child still attached.
    assert_ne!(unsafe { CloseDesktop(desk) }, 0);
    eprintln!("captures: {}", root.display());
}

fn open_preview() -> HWND {
    let template = [
        WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_CENTER as u32 | DS_MODALFRAME as u32,
        0,
        0,
        0,
        0,
        0,
    ];
    // SAFETY: user mode. Aligned template lives through creation on the private desktop.
    unsafe {
        let h = CreateDialogIndirectParamW(
            GetModuleHandleW(null()),
            template.as_ptr().cast(),
            0,
            Some(callback),
            0,
        );
        assert_ne!(h, 0);
        ShowWindow(h, SW_SHOW);
        layout::select(h, 2);
        h
    }
}
fn click(h: HWND, id: i32) {
    // SAFETY: user mode. Synchronous messages to our own test window.
    unsafe {
        let button = GetDlgItem(h, id);
        assert_ne!(IsWindowVisible(button), 0);
        SendMessageW(h, WM_NEXTDLGCTL, button as usize, 1);
        SendMessageW(button, BM_CLICK, 0, 0);
    }
}
fn close(h: HWND) {
    // SAFETY: user mode. Modeless dialog belongs to this thread.
    assert_ne!(unsafe { DestroyWindow(h) }, 0);
}
fn check(h: HWND, expected: &str, shot: i32) {
    let path = directory().unwrap().join("tcp-profile.txt");
    let bytes = fs::read(&path).unwrap();
    let v = load().unwrap().unwrap().0;
    assert_eq!(fields(h).unwrap(), v);
    let notice = || {
        let mut buf = [0u16; 512];
        // SAFETY: user mode. Local buffer is valid through this synchronous copy.
        let n = unsafe { GetDlgItemTextW(h, 302, buf.as_mut_ptr(), 512) };
        String::from_utf16_lossy(&buf[..n as usize])
    };
    assert!(!notice().contains("совпали"));
    click(h, 208);
    let notice = notice();
    eprintln!("phase {shot}: {notice}");
    capture(h, shot);
    assert_eq!(fields(h).unwrap(), v);
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert!(notice.contains(expected), "{notice}");
    set(h, 100, "edited.exe");
    assert_eq!(fields(h).unwrap()[3], v[3]);
    close(h);
}
