// SPDX-License-Identifier: GPL-3.0-only
//! Read-only modal companion to the TCP wizard. No file or service operations.
use super::*;

struct Summary {
    rows: [String; 3],
    notes: String,
}
thread_local! {
    static OPENING: std::cell::RefCell<Option<Summary>> = const { std::cell::RefCell::new(None) };
}

fn missing(v: &Fields, step: i32) -> impl Iterator<Item = usize> + '_ {
    v.iter()
        .enumerate()
        .filter_map(move |(i, s)| (s.is_empty() && group(100 + i as i32) == step).then_some(i))
}

pub(in super::super) fn show(owner: HWND, v: &Fields, notes: &str) -> Result<&'static str> {
    let summary = Summary {
        rows: std::array::from_fn(|step| {
            let names = missing(v, step as i32)
                .map(|i| match i {
                    0 => "Защищаемая программа",
                    1 => "Подключение к серверу VPN",
                    2 => "Виртуальный адаптер (TUN)",
                    _ => LABELS[i],
                })
                .collect::<Vec<_>>();
            if names.is_empty() {
                "Нет пустых полей".into()
            } else {
                names.join("   •   ")
            }
        }),
        notes: notes.trim_start().replace('\n', "\r\n"),
    };
    let template = [
        WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_CENTER as u32 | DS_MODALFRAME as u32,
        0,
        0,
        0,
        0,
        0,
    ];
    OPENING.replace(Some(summary));
    // SAFETY: user mode. DWORD-aligned empty template outlives this synchronous dialog.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            template.as_ptr().cast(),
            owner,
            Some(callback),
            0,
        )
    };
    OPENING.take();
    let target = match result {
        500..=502 => {
            let step = result as i32 - 500;
            select(owner, step);
            missing(v, step)
                .next()
                .map_or(result as i32, |i| 100 + i as i32)
        }
        2 => 202,
        _ => return Err("Не удалось открыть подробности локального черновика."),
    };
    // SAFETY: user mode. The live owner retains all edits and buttons.
    unsafe {
        SendMessageW(owner, WM_NEXTDLGCTL, GetDlgItem(owner, target) as usize, 1);
    }
    Ok("Локальный черновик. Передача и утверждение недоступны. Защита не подтверждена.")
}

fn build(h: HWND, data: &Summary) -> bool {
    // SAFETY: user mode. Use the live wizard's bounds and borrowed font.
    // The owner outlives this modal dialog. All child controls copy their text.
    unsafe {
        let owner = GetWindow(h, GW_OWNER);
        let mut r = std::mem::zeroed();
        if GetWindowRect(owner, &mut r) == 0
            || SetWindowPos(
                h,
                0,
                r.left,
                r.top,
                r.right - r.left,
                r.bottom - r.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            ) == 0
        {
            return false;
        }
        SetWindowTextW(h, w("VPN Guard • Подробности черновика").as_ptr());
        SetWindowLongPtrW(h, GWLP_USERDATA, -1);
        let l = Layout::new(h);
        let font = GetPropW(owner, w("vg.text").as_ptr());
        let add = |id: i32, text: &str, x, y, width, height| {
            let (class, style) = match id {
                601 => (
                    "EDIT",
                    WS_TABSTOP | WS_VSCROLL | (ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL) as u32,
                ),
                610..=612 => ("STATIC", 0x80), // SS_NOPREFIX
                _ => ("BUTTON", WS_TABSTOP | BS_OWNERDRAW as u32),
            };
            let child = CreateWindowExW(
                0,
                w(class).as_ptr(),
                w(text).as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                l.x(x),
                l.y(y),
                l.x(width),
                l.y(height),
                h,
                id as isize,
                GetModuleHandleW(null()),
                null(),
            );
            if child == 0 {
                return false;
            }
            SendMessageW(child, WM_SETFONT, font as usize, 0);
            true
        };
        for i in 0..3 {
            let y = 106 + i * 76;
            if !add(500 + i, NAV[i as usize], 12, y + 7, 187, 45)
                || !add(610 + i, &data.rows[i as usize], 264, y + 12, 640, 43)
            {
                return false;
            }
        }
        add(601, &data.notes, 264, 394, 643, 118)
            && add(2, "Вернуться в профиль", 698, 550, 230, 42)
    }
}
fn paint(h: HWND, dc: HDC) {
    let l = Layout::new(h);
    let c = Canvas(dc);
    let label = |x, y, width, size, color, s: &str| l.label(&c, x, y, width, size, color, s);
    l.panel(&c, 0, 0, 960, 620, 0, BG);
    l.panel(&c, 0, 0, 211, 620, 0, NAVY);
    label(23, 29, 44, 31, 0x66e3c2, "\u{ea18}");
    label(67, 28, 140, -23, WHITE, "VPN Guard");
    label(25, 82, 178, -13, 0x93acc6, "ПЕРЕЙТИ К ШАГУ");
    label(242, 23, 460, -28, INK, "Что осталось заполнить");
    l.panel(&c, 720, 27, 208, 32, 24, 0xe2ebf5);
    label(739, 32, 186, -15, 0x385677, "Локальный черновик");
    label(
        243,
        65,
        685,
        16,
        MUTED,
        "Передача и утверждение недоступны. Защита не подтверждена.",
    );
    for i in 0..3 {
        l.panel(&c, 242, 106 + i * 76, 686, 64, 16, WHITE);
    }
    label(243, 337, 670, -19, INK, "Проверка файлов и рекомендации");
    l.panel(&c, 242, 378, 686, 150, 18, WHITE);
    label(
        243,
        561,
        440,
        15,
        MUTED,
        "Esc   •   Вернуться без изменения полей",
    );
}

extern "system" fn callback(h: HWND, m: u32, wp: usize, lp: isize) -> isize {
    // SAFETY: user mode. Win32 lends the DC during paint and owner-draw notifications.
    unsafe {
        match m {
            WM_INITDIALOG => {
                let Some(data) = OPENING.take() else {
                    return 0;
                };
                if !build(h, &data) {
                    EndDialog(h, -1);
                }
                1
            }
            WM_COMMAND if matches!(wp, 2 | 500..=502) => {
                EndDialog(h, wp as isize);
                1
            }
            WM_CLOSE => {
                EndDialog(h, 2);
                1
            }
            WM_PAINT => {
                let mut ps = std::mem::zeroed();
                let dc = BeginPaint(h, &mut ps);
                paint(h, dc);
                EndPaint(h, &ps);
                1
            }
            WM_PRINTCLIENT => {
                paint(h, wp as HDC);
                1
            }
            WM_DRAWITEM | WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
                dispatch(h, m, wp, lp).unwrap_or(0)
            }
            _ => 0,
        }
    }
}
