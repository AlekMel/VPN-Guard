// SPDX-License-Identifier: GPL-3.0-only
//! Native edits and buttons keep the existing command IDs and dialog keyboard loop.
use super::super::{Canvas, INK, MUTED, TEAL, WHITE, rgb};
use super::*;
use std::ptr::null;
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED};

#[path = "profile_details.rs"]
pub(super) mod details;

const NAVY: u32 = 0x13263e;
const BG: u32 = 0xf2f5f9;
const NAV: [&str; 4] = ["Приложения", "Сеть и DNS", "Отпечатки", "Решение"];
const ICON: [&str; 4] = ["\u{e71d}", "\u{e774}", "\u{e928}", "\u{e8d7}"];

const NEXT: i32 = 504;

#[link(name = "user32")]
unsafe extern "system" {
    fn GetFocus() -> HWND;
}

#[cfg(test)]
thread_local! {
    pub(super) static FORCE_CONTRAST: std::cell::Cell<bool> = const {std::cell::Cell::new(false)};
}
fn contrast() -> bool {
    #[cfg(test)]
    if FORCE_CONTRAST.get() {
        return true;
    }
    // HIGHCONTRASTW without adding a dependency feature.
    #[repr(C)]
    struct Contrast {
        size: u32,
        flags: u32,
        scheme: *mut u16,
    }
    let mut data = Contrast {
        size: size_of::<Contrast>() as u32,
        flags: 0,
        scheme: std::ptr::null_mut(),
    };
    // SAFETY: user mode. Read only, writable structure lives through the call.
    unsafe {
        SystemParametersInfoW(SPI_GETHIGHCONTRAST, data.size, (&raw mut data).cast(), 0) == 0
            || data.flags & 1 != 0
    }
}
fn system(index: i32) -> u32 {
    // SAFETY: user mode, COLOR_* indices, no pointers or owned resources.
    rgb(unsafe { GetSysColor(index) })
}

#[derive(Clone, Copy)]
struct Layout {
    i: i32,
    j: i32,
    hc: bool,
}
impl Layout {
    fn new(h: HWND) -> Self {
        // SAFETY: user mode. Synchronous read of our dialog's client area.
        unsafe {
            let mut r = std::mem::zeroed();
            GetClientRect(h, &mut r);
            Self {
                i: r.right,
                j: r.bottom,
                hc: contrast(),
            }
        }
    }
    fn x(self, n: i32) -> i32 {
        n * self.i / 960
    }
    fn y(self, n: i32) -> i32 {
        n * self.j / 620
    }
    fn font(self, n: i32) -> i32 {
        n.signum() * self.x(n.abs()).min(self.y(n.abs())).max(11)
    }
    #[allow(clippy::too_many_arguments)]
    fn panel(self, c: &Canvas, x: i32, y: i32, width: i32, height: i32, r: i32, color: u32) {
        let color = if self.hc {
            system(if height <= 3 {
                COLOR_WINDOWTEXT
            } else {
                COLOR_WINDOW
            })
        } else {
            color
        };
        if r == 0 {
            fill(
                c.0,
                RECT {
                    left: self.x(x),
                    top: self.y(y),
                    right: self.x(x + width),
                    bottom: self.y(y + height).max(self.y(y) + 1),
                },
                color,
            );
            return;
        }
        c.panel(
            self.x(x),
            self.y(y),
            self.x(width),
            self.y(height),
            self.x(r),
            color,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn label(self, c: &Canvas, x: i32, y: i32, width: i32, size: i32, color: u32, s: &str) {
        c.label(
            self.x(x),
            self.y(y),
            self.x(width),
            self.font(size),
            if self.hc {
                system(COLOR_WINDOWTEXT)
            } else {
                color
            },
            s,
        )
    }
}
fn page(h: HWND) -> i32 {
    // SAFETY: user mode. Dialog user slot holds only a page index.
    unsafe { GetWindowLongPtrW(h, GWLP_USERDATA) as i32 }
}
fn group(id: i32) -> i32 {
    match id {
        100..=102 | 150..=154 => 0,
        106..=110 | 209..=212 | 214 => 1,
        114 | 115 | 215..=220 => 4,
        103..=105 | 111..=112 | 208 => 2,
        _ => 3,
    }
}
fn position(id: i32) -> (i32, i32, i32) {
    match id {
        100..=102 => (310, 166 + (id - 100) * 107, 458),
        114 => (264, 165, 216),
        115 => (505, 165, 396),
        106 => (264, 165, 315),
        107 => (602, 165, 136),
        108 => (761, 165, 142),
        109 | 110 => (264, 263 + (id - 109) * 95, 639),
        _ => (
            264,
            143 + 65 * (if id < 106 { id - 103 } else { id - 108 }),
            639,
        ),
    }
}
pub(super) fn select(h: HWND, index: i32) {
    // SAFETY: user mode. Only show/hide our own live controls. Hidden edits
    // retain their text, and native dialog traversal skips them.
    unsafe {
        if index != 1 {
            super::adapters::reset(h);
        }
        if index != 4 {
            set(h, 114, "");
            set(h, 115, "");
        }
        for id in [201, 202] {
            ShowWindow(
                GetDlgItem(h, id),
                if index == 4 { SW_HIDE } else { SW_SHOWNA },
            );
        }
        SetWindowLongPtrW(h, GWLP_USERDATA, index as isize);
        for id in (100..113)
            .chain(114..116)
            .chain(150..155)
            .chain(203..213)
            .chain(214..222)
        {
            ShowWindow(
                GetDlgItem(h, id),
                if group(id) == index {
                    SW_SHOWNA
                } else {
                    SW_HIDE
                },
            );
        }
        ShowWindow(
            GetDlgItem(h, NEXT),
            if index < 3 { SW_SHOWNA } else { SW_HIDE },
        );
        if index == 4 {
            SendMessageW(h, WM_NEXTDLGCTL, GetDlgItem(h, 114) as usize, 1);
        }
        InvalidateRect(GetDlgItem(h, 202), null(), 1);
        InvalidateRect(h, null(), 1);
        for id in 500..504 {
            InvalidateRect(GetDlgItem(h, id), null(), 1);
        }
    }
}
pub(super) fn build(h: HWND, preview: bool) -> bool {
    let l = Layout::new(h);
    let mut valid = true;
    // SAFETY: user mode. Standard children copy all strings. The dialog owns
    // two shared fonts, deleted only at WM_NCDESTROY after child destruction.
    unsafe {
        for (key, family, size) in [("vg.text", "Segoe UI", 15), ("vg.hash", "Consolas", 14)] {
            let font = CreateFontW(
                -l.font(size),
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                w(family).as_ptr(),
            );
            if font == 0 || SetPropW(h, w(key).as_ptr(), font) == 0 {
                if font != 0 {
                    DeleteObject(font);
                }
                return false;
            }
        }
        let mut add = |id: i32, label: &str, x, y, width, height| {
            let edit = matches!(id, 100..=112 | 114 | 115);
            let disabled = (preview && matches!(id, 203..=207 | 215..=219 | 221))
                || (id == 204 && !setup::admin());
            let (class, style) = if edit {
                ("EDIT", WS_TABSTOP | ES_AUTOHSCROLL as u32)
            } else if id == 210 || id == 211 {
                (
                    "COMBOBOX",
                    WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
                )
            } else if id == 302 {
                ("STATIC", 0x80) // SS_NOPREFIX
            } else {
                ("BUTTON", WS_TABSTOP | BS_OWNERDRAW as u32)
            };
            let child = CreateWindowExW(
                0,
                w(class).as_ptr(),
                w(label).as_ptr(),
                WS_CHILD | WS_VISIBLE | style | if disabled { WS_DISABLED } else { 0 },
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
                valid = false;
                return;
            }
            let font = GetPropW(
                h,
                w(if edit && group(id) == 2 {
                    "vg.hash"
                } else {
                    "vg.text"
                })
                .as_ptr(),
            );
            SendMessageW(child, WM_SETFONT, font as usize, 0);
        };
        for (i, name) in NAV.iter().enumerate() {
            add(500 + i as i32, name, 12, 116 + i as i32 * 53, 187, 45)
        }
        add(213, "Открыть черновик", 16, 377, 179, 40);
        add(153, "Найти VPN", 473, 26, 130, 38);
        add(154, "Папка…", 615, 26, 116, 38);
        add(214, "Профиль DNS…", 264, 402, 189, 34);
        add(114, "", 264, 165, 216, 23);
        add(115, "", 505, 165, 396, 23);
        add(216, "Создать черновик", 264, 211, 197, 38);
        add(215, "Просмотреть", 264, 308, 148, 38);
        add(217, "Утвердить", 426, 308, 132, 38);
        add(218, "Отозвать", 572, 308, 116, 38);
        add(219, "Получить из службы", 701, 308, 203, 38);
        add(220, "Назад к сети", 242, 550, 180, 42);
        add(209, "Найти адаптеры", 735, 58, 193, 38);
        add(210, "", 490, 224, 413, 165);
        add(211, "", 490, 319, 413, 165);
        add(212, "Вставить пару GUID", 681, 402, 222, 34);
        add(208, "Получить из EXE", 735, 58, 193, 38);
        for id in [
            100, 101, 102, 106, 107, 108, 109, 110, 103, 104, 105, 111, 112,
        ] {
            let (x, y, width) = position(id);
            add(id, "", x, y, width, 23);
            if id <= 102 {
                add(id + 50, "Выбрать EXE", 789, y - 8, 116, 36)
            }
        }
        for (id, name, x, y, width) in [
            (206, "Статус службы", 263, 173, 169),
            (203, "Ручной черновик", 446, 173, 188),
            (221, "Передать со связью DNS", 646, 173, 257),
            (204, "Утвердить / повторить", 263, 269, 223),
            (205, "Отозвать решение", 501, 269, 192),
            (207, "Архив журнала", 263, 370, 172),
            (201, "Сохранить локально", 242, 550, 216),
            (202, "Подробности", 472, 550, 144),
            (2, "Закрыть", 630, 550, 120),
            (NEXT, "Далее  →", 764, 550, 164),
        ] {
            add(id, name, x, y, width, 42)
        }
        add(
            302,
            if preview {
                "Предпросмотр. Решения службы недоступны."
            } else if !setup::admin() {
                "Для утверждения откройте «Служба» → «Открыть от администратора»."
            } else {
                "После перезапуска службы требуется повторное утверждение."
            },
            285,
            463,
            623,
            57,
        );
        select(h, 0);
    }
    valid
}

fn fill(dc: HDC, r: RECT, color: u32) {
    // SAFETY: user mode. FillRect borrows this stack rectangle and brush
    // synchronously; the brush is never selected into a retained DC.
    unsafe {
        let brush = CreateSolidBrush(rgb(color));
        FillRect(dc, &r, brush);
        DeleteObject(brush);
    }
}
fn paint(h: HWND, dc: HDC) {
    let l = Layout::new(h);
    let c = Canvas(dc);
    let p = page(h);
    let panel = |x, y, w, b, r, col| l.panel(&c, x, y, w, b, r, col);
    let label = |x, y, w, s, col, t: &str| l.label(&c, x, y, w, s, col, t);
    panel(0, 0, 960, 620, 0, BG);
    panel(0, 0, 211, 620, 0, NAVY);
    label(23, 29, 44, 31, 0x66e3c2, "\u{ea18}");
    label(67, 28, 140, -23, WHITE, "VPN Guard");
    label(
        25,
        88,
        178,
        -12,
        0x93acc6,
        &format!("ПРОФИЛЬ TCP   •   {} ИЗ 4", if p == 4 { 2 } else { p + 1 }),
    );
    panel(24, 480, 163, 1, 0, 0x33506a);
    label(25, 503, 24, 17, 0x84e8d2, "\u{e72e}");
    label(49, 503, 152, -14, WHITE, "Защита VPN");
    label(25, 529, 179, 14, 0xc0cfdf, "Не подтверждена");
    label(25, 556, 177, 13, 0x93acc6, "Решение не открывает");
    label(25, 574, 177, 13, 0x93acc6, "VPN и не снимает запрет.");
    let (title, hint) = match p {
        0 => (
            "Выберите EXE",
            "Поиск предлагает варианты. Неизвестные пути можно оставить пустыми.",
        ),
        1 => (
            "Настройте сеть и DNS",
            "Выберите два адаптера или введите GUID вручную.",
        ),
        4 => (
            "Политика DNS",
            "Цель правила — только TUN  •  UDP и TCP 53  •  без резерва",
        ),
        2 => (
            "Введите отпечатки",
            "Сверьте SHA-256 с независимым источником.",
        ),
        _ => (
            "Проверьте профиль",
            "До передачи или утверждения откройте «Подробности» и сверьте отпечатки.",
        ),
    };
    label(242, 27, 490, -29, INK, title);
    label(243, 69, 685, 16, MUTED, hint);
    let preview = !machine();
    let top = if matches!(p, 1 | 2) { 20 } else { 31 };
    panel(769, top, 159, 30, 26, 0xe2ebf5);
    label(
        793,
        top + 5,
        133,
        -14,
        0x385677,
        if draft::active() && p == 4 {
            "Черновик TCP"
        } else if draft::active() {
            "Черновик"
        } else if preview {
            "Предпросмотр"
        } else {
            "Профиль TCP"
        },
    );
    panel(242, 105, 686, 336, 20, WHITE);
    if p == 0 {
        for (i, (name, hint, icon)) in [
            (
                "Защищаемая программа",
                "Выберите EXE приложения, которое должно работать только через VPN.",
                "\u{e71d}",
            ),
            (
                "Подключение к серверу VPN",
                "Укажите EXE, который сам открывает TCP-соединение с сервером.",
                "\u{e968}",
            ),
            (
                "Виртуальный адаптер (TUN)",
                "Укажите EXE, который создаёт виртуальный сетевой адаптер.",
                "\u{e839}",
            ),
        ]
        .iter()
        .enumerate()
        {
            let y = 110 + 107 * i as i32;
            panel(261, y + 7, 35, 35, 12, 0xe3f4f1);
            label(269, y + 14, 26, 19, TEAL, icon);
            label(310, y, 594, -18, INK, name);
            label(310, y + 23, 594, 15, MUTED, hint);
        }
    } else if p == 4 {
        label(264, 130, 220, -15, INK, "DNS • IPv4");
        label(505, 130, 390, -15, INK, "DNS • IPv6");
        label(
            478,
            211,
            432,
            14,
            MUTED,
            "Номер и GUID TUN берутся из формы сети.",
        );
        label(
            478,
            231,
            432,
            14,
            MUTED,
            "Черновик DNS записывается в службу.",
        );
        label(264, 271, 630, -17, INK, "Запись службы");
        label(
            264,
            365,
            635,
            15,
            MUTED,
            "Утверждает администратор. Изоляция не проверена. DNS Windows не меняется.",
        );
        label(
            264,
            393,
            635,
            15,
            MUTED,
            "Получить из службы — сверить номер и SHA-256 перед вставкой.",
        );
    } else if p <= 2 {
        for id in 103..113 {
            if group(id) != p {
                continue;
            }
            let (x, y, width) = position(id);
            label(x, y - 27, width, -15, INK, LABELS[(id - 100) as usize]);
        }
    } else {
        label(
            264,
            128,
            636,
            -17,
            INK,
            "Проверка и передача сохранённого профиля",
        );
        label(
            264,
            235,
            636,
            -16,
            INK,
            "После перезапуска службы подтвердите профиль заново",
        );
        label(
            264,
            331,
            636,
            15,
            MUTED,
            "Архив нужен только при заполнении журнала операций.",
        );
    }
    for id in (100..113).chain(114..116).filter(|&id| group(id) == p) {
        let (x, y, width) = position(id);
        // SAFETY: user mode. Compare handles on the owning UI thread.
        let focus = unsafe { GetFocus() == GetDlgItem(h, id) };
        let edge = if l.hc {
            system(COLOR_WINDOWTEXT)
        } else if focus {
            TEAL
        } else {
            0xb6c5d6
        };
        let inset = if focus { 2 } else { 1 };
        let (left, top, w, b) = (l.x(x - 6), l.y(y - 5), l.x(width + 12), l.y(34));
        c.panel(left, top, w, b, 9, edge);
        c.panel(
            left + inset,
            top + inset,
            w - 2 * inset,
            b - 2 * inset,
            8,
            if l.hc { system(COLOR_WINDOW) } else { WHITE },
        );
    }
    panel(242, 451, 686, 73, 16, WHITE);
    panel(243, 463, 3, 49, 0, 0x68b4b1);
    label(258, 464, 25, 17, TEAL, "\u{e946}");
}

fn draw(h: HWND, item: &DRAWITEMSTRUCT) {
    let id = item.CtlID as i32;
    let c = Canvas(item.hDC);
    let l = Layout::new(h);
    let r = item.rcItem;
    let nav = (500..504).contains(&id);
    let active = nav && (id - 500 == page(h) || (page(h) == 4 && id == 501));
    let disabled = item.itemState & ODS_DISABLED != 0;
    let pressed = item.itemState & ODS_SELECTED != 0;
    let primary = id == NEXT || (id == 202 && page(h) == 3);
    let (bg, fg) = if l.hc {
        if disabled {
            (system(COLOR_BTNFACE), system(COLOR_GRAYTEXT))
        } else if active || pressed || primary {
            (system(COLOR_HIGHLIGHT), system(COLOR_HIGHLIGHTTEXT))
        } else {
            (system(COLOR_BTNFACE), system(COLOR_BTNTEXT))
        }
    } else if nav {
        if active || pressed {
            (0x244762, 0x83efda)
        } else {
            (NAVY, 0xd6e0ee)
        }
    } else if disabled {
        (0xeff2f6, 0x536983)
    } else if pressed {
        (0x105750, WHITE)
    } else if primary {
        (TEAL, WHITE)
    } else if id == 2 {
        (0xe4eaf1, INK)
    } else {
        (0xe0efef, TEAL)
    };
    fill(
        c.0,
        r,
        if l.hc {
            system(COLOR_WINDOW)
        } else if nav {
            NAVY
        } else if (150..153).contains(&id) || (203..208).contains(&id) {
            WHITE
        } else {
            BG
        },
    );
    c.panel(0, 0, r.right, r.bottom, 14, bg);
    // SAFETY: user mode. Synchronous WM_DRAWITEM borrows the child and DC;
    // the local font is restored before deletion.
    unsafe {
        let mut text = [0u16; 80];
        let n = GetWindowTextW(item.hwndItem, text.as_mut_ptr(), 80);
        if nav {
            c.label(
                l.x(15),
                l.y(12),
                l.x(23),
                l.font(18),
                fg,
                ICON[(id - 500) as usize],
            );
            c.label(
                l.x(47),
                l.y(11),
                l.x(136),
                l.font(-16),
                fg,
                &String::from_utf16_lossy(&text[..n as usize]),
            );
        } else {
            let font = CreateFontW(
                -l.font(15),
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                w("Segoe UI Semibold").as_ptr(),
            );
            let old = SelectObject(item.hDC, font);
            SetTextColor(item.hDC, rgb(fg));
            SetBkMode(item.hDC, TRANSPARENT as i32);
            let mut rect = r;
            DrawTextW(
                item.hDC,
                text.as_ptr(),
                n,
                &mut rect,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
            SelectObject(item.hDC, old);
            DeleteObject(font);
        }
        if l.hc || item.itemState & ODS_FOCUS != 0 {
            let brush = CreateSolidBrush(rgb(fg));
            let mut frame = r;
            InflateRect(&mut frame, -2, -2);
            FrameRect(item.hDC, &frame, brush);
            DeleteObject(brush);
        }
        if item.itemState & ODS_FOCUS != 0 {
            let mut rect = r;
            InflateRect(&mut rect, -4, -4);
            DrawFocusRect(item.hDC, &rect);
        }
    }
}

pub(super) fn dispatch(h: HWND, m: u32, wp: usize, lp: isize) -> Option<isize> {
    // SAFETY: user mode. WM_DRAWITEM supplies a synchronous DRAWITEMSTRUCT.
    // Paint DC is paired with EndPaint; WM_PRINTCLIENT and CTLCOLOR lend a DC.
    unsafe {
        match m {
            WM_COMMAND if wp == NEXT as usize => {
                let current = page(h);
                if current < 3 && !RUNNING.get() {
                    let nav = GetDlgItem(h, 501 + current);
                    SendMessageW(h, WM_NEXTDLGCTL, nav as usize, 1);
                    select(h, current + 1);
                }
                Some(1)
            }
            WM_COMMAND
                if (100..113).contains(&(wp & 0xffff))
                    && matches!((wp >> 16) as u32, EN_SETFOCUS | EN_KILLFOCUS) =>
            {
                InvalidateRect(h, null(), 0);
                None
            }
            WM_SYSCOLORCHANGE | WM_SETTINGCHANGE => {
                RedrawWindow(h, null(), 0, RDW_INVALIDATE | RDW_ALLCHILDREN);
                None
            }
            WM_PAINT => {
                let mut ps = std::mem::zeroed();
                let dc = BeginPaint(h, &mut ps);
                paint(h, dc);
                EndPaint(h, &ps);
                Some(1)
            }
            WM_PRINTCLIENT => {
                paint(h, wp as HDC);
                Some(1)
            }
            WM_DRAWITEM if lp != 0 => {
                draw(h, &*(lp as *const DRAWITEMSTRUCT));
                Some(1)
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
                if contrast() {
                    SetBkColor(wp as HDC, GetSysColor(COLOR_WINDOW));
                    SetTextColor(wp as HDC, GetSysColor(COLOR_WINDOWTEXT));
                    return Some(GetSysColorBrush(COLOR_WINDOW));
                }
                SetBkColor(wp as HDC, rgb(WHITE));
                SetTextColor(
                    wp as HDC,
                    rgb(if m == WM_CTLCOLORSTATIC { MUTED } else { INK }),
                );
                Some(GetStockObject(WHITE_BRUSH))
            }
            WM_NCDESTROY => {
                for key in ["vg.text", "vg.hash"] {
                    let f = RemovePropW(h, w(key).as_ptr());
                    if f != 0 {
                        DeleteObject(f);
                    }
                }
                None
            }
            _ => None,
        }
    }
}
