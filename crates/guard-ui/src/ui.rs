// SPDX-License-Identifier: GPL-3.0-only
use super::{bridge, probe::*, store::*};
use guard_runtime::{Barrier, Error, Request, Status, network::Network, request};
use std::{
    cell::{Cell, RefCell},
    mem::zeroed,
    ptr::null,
};
use windows_sys::Win32::{
    Foundation::*, Graphics::Gdi::*, System::LibraryLoader::*, UI::WindowsAndMessaging::*,
};
#[path = "gate_view.rs"]
mod gate_view;
#[path = "pending.rs"]
mod pending;
#[path = "lock_recovery.rs"]
mod recovery;
#[path = "review_display.rs"]
mod review_display;
#[path = "tcp.rs"]
mod tcp;
const INK: u32 = 0x172843;
const MUTED: u32 = 0x516480;
const TEAL: u32 = 0x006e68;
const WHITE: u32 = 0xffffff;
const NAV: [&str; 7] = [
    "Обзор",
    "Приложения",
    "Карантин",
    "Журнал",
    "Диагностика",
    "Настройки",
    "Служба",
];
const ICON: [&str; 7] = [
    "\u{e80f}", "\u{e71d}", "\u{e72e}", "\u{e81c}", "\u{e9d9}", "\u{e713}", "\u{e839}",
];
fn rgb(c: u32) -> u32 {
    c.swap_bytes() >> 8
}
struct Canvas(HDC);
impl Canvas {
    fn panel(&self, x: i32, y: i32, b: i32, h: i32, r: i32, c: u32) {
        // SAFETY: user mode. Paint DC valid until EndPaint. Restore GDI selections before deleting the brush.
        unsafe {
            let brush = CreateSolidBrush(rgb(c));
            let old = SelectObject(self.0, brush);
            let pen = SelectObject(self.0, GetStockObject(NULL_PEN));
            RoundRect(self.0, x, y, x + b, y + h, r, r);
            SelectObject(self.0, pen);
            SelectObject(self.0, old);
            DeleteObject(brush);
        }
    }
    fn label(&self, x: i32, y: i32, b: i32, size: i32, c: u32, s: &str) {
        let family = if s.starts_with(|ch: char| ch as u32 >= 0xe000 && ch as u32 <= 0xf8ff) {
            "Segoe MDL2 Assets"
        } else if size < 0 {
            "Segoe UI Semibold"
        } else {
            "Segoe UI"
        };
        // SAFETY: user mode. Null-terminated strings survive the synchronous call. Font is local and restored.
        unsafe {
            let f = CreateFontW(
                -size.abs(),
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
            let old = SelectObject(self.0, f);
            SetTextColor(self.0, rgb(c));
            SetBkMode(self.0, TRANSPARENT as i32);
            let mut rect = RECT {
                left: x,
                top: y,
                right: x + b,
                bottom: y + size.abs() + 10,
            };
            DrawTextW(
                self.0,
                w(s).as_ptr(),
                -1,
                &mut rect,
                DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
            );
            SelectObject(self.0, old);
            DeleteObject(f);
        }
    }
}
struct Snapshot {
    intent: Result<Status, Error>,
    network: Option<Network>,
    block: Option<bool>,
    installed: Option<guard_runtime::InstalledLock>,
}
struct App {
    gate: gate_view::View,
    refresh: Option<pending::Pending<Snapshot>>,
    block: Option<bool>,
    installed: Option<guard_runtime::InstalledLock>,
    network: Option<Network>,
    inventory: guard_runtime::inventory::Inventory,
    intent: Result<Status, Error>,
    store: Option<Store>,
    offset: usize,
    busy: bool,
    warning: String,
    page: usize,
    p: Probe,
    buttons: Vec<(RECT, usize)>,
    focus: Option<usize>,
    pressed: Option<usize>,
}
thread_local! {
    static APP: RefCell<App> = RefCell::new(App {
        gate: Default::default(),
        refresh:None,
        block:None,
        installed:None,
        intent: Err(Error::Unavailable),
        network:None,
        inventory: Default::default(),
        store: root().and_then(Store::open).ok(),
        offset: 0,
        busy: false,
        warning: String::new(),
        page: if std::env::args_os().nth(1).is_some_and(|s|s=="--admin"){6}else{0},
        #[cfg(not(test))]
        p: Probe::read(),
        #[cfg(test)]
        p: overview_tests::initial_probe(),
        buttons: vec![],
        focus: None,
        pressed: None,
    });
}
impl App {
    fn button(
        &mut self,
        c: &Canvas,
        id: usize,
        xy: (i32, i32),
        width: i32,
        label: &str,
        primary: bool,
    ) {
        let (x, y) = xy;
        c.panel(x, y, width, 40, 14, if primary { TEAL } else { 0xe0efef });
        c.label(
            x + 15,
            y + 9,
            width - 21,
            -15,
            if primary { WHITE } else { TEAL },
            label,
        );
        self.buttons.push((
            RECT {
                left: x,
                top: y,
                right: x + width,
                bottom: y + 40,
            },
            id,
        ))
    }
    fn draw(&mut self, c: &Canvas) {
        self.buttons.clear();
        c.panel(0, 0, 1000, 620, 0, 0xf2f5f9);
        c.panel(0, 0, 211, 620, 0, 0x13263e);
        c.label(23, 29, 44, 31, 0x66e3c2, "\u{ea18}");
        c.label(67, 28, 140, -23, WHITE, "VPN Guard");
        c.label(25, 92, 160, -12, 0x93acc6, "УПРАВЛЕНИЕ");
        for (i, s) in NAV.iter().enumerate() {
            let y = 120 + i as i32 * 53;
            let color = if i == self.page {
                c.panel(12, y, 187, 45, 16, 0x244762);
                0x83efda
            } else {
                0xd6e0ee
            };
            c.label(27, y + 13, 26, 18, color, ICON[i]);
            c.label(58, y + 10, 140, -16, color, s);
            self.buttons.push((
                RECT {
                    left: 12,
                    top: y,
                    right: 199,
                    bottom: y + 45,
                },
                i,
            ))
        }
        c.label(
            25,
            544,
            175,
            -15,
            WHITE,
            if bridge::target().ok().flatten().is_some() {
                "Тестовый процесс"
            } else {
                "Локальный режим"
            },
        );
        c.label(25, 570, 170, 14, 0xaac0d8, "Windows  •  v0.1.0");
        c.label(243, 23, 470, -29, INK, NAV[self.page]);
        c.label(
            244,
            63,
            465,
            15,
            MUTED,
            &if self.gate.details.is_some() {
                "Сведения о проверке".to_owned()
            } else {
                format!("Проверка Windows  •  {}", self.p.time)
            },
        );
        self.button(c, 10, (842, 32), 125, "Обновить", false);
        let data = self
            .store
            .as_ref()
            .map(|s| s.data.clone())
            .unwrap_or_default();
        let chosen = if data.wifi.is_empty() {
            "Не выбран"
        } else {
            self.p
                .wifi
                .iter()
                .find(|a| a.2 == data.wifi)
                .map_or("Устройство отсутствует", |a| {
                    a.0.as_str()
                })
        };
        let note = if self.store.is_none() {
            "Ошибка чтения draft.txt. Запись отключена."
        } else if IN_ACTION.get() {
            "Операция выполняется…"
        } else if self.refresh.is_some() {
            "Запрос состояния службы…"
        } else if self.busy {
            "Проверка файлов…"
        } else {
            header_notice(&self.warning)
        };
        c.label(500, 63, 455, -14, 0x964711, note);
        if self.page == 0 {
            c.panel(243, 105, 724, 132, 22, 0xffefd7);
            c.label(267, 143, 58, 43, 0x995009, "\u{e7ba}");
            c.label(333, 124, 610, -24, 0x733908, "Защита не подтверждена");
            c.label(
                333,
                164,
                613,
                16,
                0x6a4621,
                overview(
                    self.intent.is_ok(),
                    self.block,
                    bridge::target() != Ok(None),
                    self.refresh.is_some(),
                ),
            );
            c.label(
                333,
                192,
                614,
                -16,
                0x6a4621,
                "Возможен обход VPN. Запрет по пути EXE не защищает другие пути.",
            );
            for (i, (title, v, desc)) in [
                (
                    "Статус VPN",
                    "Не подтверждён",
                    self.network.map_or_else(
                        || format!("v2rayN  •  {}", self.p.vpn),
                        |n| n.route_summary().to_string(),
                    ),
                ),
                (
                    "Wi-Fi",
                    if data.wifi.is_empty() {
                        "Не выбран"
                    } else {
                        self.p.wifi.iter().find(|a| a.2 == data.wifi).map_or(
                            "Не обнаружен",
                            |a| {
                                if a.1 {
                                    "Подключён"
                                } else {
                                    "Отключён"
                                }
                            },
                        )
                    },
                    if data.wifi.is_empty() {
                        "Нет привязки Direct".into()
                    } else {
                        format!("Выбран • {chosen}")
                    },
                ),
                (
                    "DNS браузера",
                    "Не проверен",
                    self.network
                        .map_or("Нет данных от службы", Network::doh)
                        .into(),
                ),
            ]
            .iter()
            .enumerate()
            {
                let x = 243 + i as i32 * 247;
                c.panel(x, 256, 230, 127, 20, WHITE);
                c.label(x + 18, 272, 200, 15, MUTED, title);
                c.label(x + 18, 300, 200, -21, INK, v);
                c.label(x + 18, 346, 200, 14, MUTED, desc);
            }
            c.panel(243, 402, 724, 182, 20, WHITE);
            c.label(
                265,
                421,
                680,
                -21,
                INK,
                &format!(
                    "Приложения   ·   {}        В карантине   ·   {}",
                    data.rules.len(),
                    data.rules.iter().filter(|r| r.hold).count()
                ),
            );
            c.label(
                265,
                460,
                678,
                16,
                INK,
                "Мастер поможет настроить профиль TCP. Сам по себе профиль не включает защиту.",
            );
            c.label(
                265,
                487,
                678,
                16,
                MUTED,
                if self.store.is_none() {
                    "Черновик недоступен. Проверьте доступ к draft.txt и откройте окно заново."
                } else if data.rules.is_empty() {
                    "Для черновика правила выберите «Приложения» → «Добавить EXE»."
                } else {
                    "Правила в редакторе — черновики. Их сохранение не меняет трафик."
                },
            );
            self.button(c, 49, (265, 525), 174, "Настроить VPN", true);
            self.button(c, 1, (452, 525), 148, "Приложения", false);
            self.button(c, 4, (613, 525), 148, "Диагностика", false);
            self.button(c, 6, (774, 525), 169, "Статус службы", false);
        } else {
            c.panel(243, 105, 724, 479, 20, WHITE);
            match self.page {
                4 if self.gate.details.is_some() => self.draw_gate_details(c),
                4 => {
                    self.button(c, 50, (724, 115), 220, "Проверить причину", true);
                    let inv = self.inventory;
                    let n = self.network;
                    let empty = if self.intent.is_err() {
                        "Нет данных от службы"
                    } else {
                        "Нет свежего отчёта"
                    };
                    let update = n.map_or_else(
                        || empty.to_string(),
                        |v| format!("№ {}  ·  {}", v.serial, v.change()),
                    );
                    c.label(
                        267,
                        116,
                        660,
                        -19,
                        INK,
                        "Маршруты Windows   ·   Доступ через VPN закрыт",
                    );
                    c.label(267, 140, 662, 14, MUTED, &update);
                    for (i, (title, value)) in [
                        ("IPv4", n.map(|v| Network::path(v.v4))),
                        ("IPv6", n.map(|v| Network::path(v.v6))),
                        ("Wi-Fi в правилах службы", n.map(Network::wifi)),
                        ("Политика DoH Яндекса в Windows", n.map(Network::doh)),
                    ]
                    .iter()
                    .enumerate()
                    {
                        let x = 267 + (i as i32 % 2) * 344;
                        let y = 163 + (i as i32 / 2) * 83;
                        c.panel(x, y, 331, 74, 16, 0xf1f5fa);
                        c.label(x + 15, y + 9, 303, 15, MUTED, title);
                        c.label(x + 15, y + 33, 303, -19, INK, value.unwrap_or(empty));
                    }
                    let layer = match inv.sublayer {
                        Some(true) => "найден",
                        Some(false) => "не найден",
                        None => "нет данных",
                    };
                    let system = format!("{}  /  {}", self.p.driver, layer);
                    let vpn = n.map_or_else(
                        || empty.into(),
                        |v| format!("{} • {}", v.vpn_rules, v.vpn_reason()),
                    );
                    for (i, (title, value)) in [
                        ("Имена процессов VPN", n.map_or(empty, Network::processes)),
                        (
                            "Маршруты к DNS виртуального адаптера",
                            n.map_or(empty, Network::dns_links),
                        ),
                        ("«Только VPN» • число правил / наблюдения", &vpn),
                        ("Служба VpnGuard (SCM) / подслой WFP", &system),
                    ]
                    .iter()
                    .enumerate()
                    {
                        let y = 337 + i as i32 * 33;
                        c.label(267, y, 387, 15, MUTED, title);
                        c.label(658, y, 295, -16, INK, value);
                    }
                    self.button(c, 11, (267, 484), 226, "Сохранить отчёт JSON", true);
                    self.button(c, 12, (507, 484), 200, "Проверить TOML", false);
                    self.button(c, 47, (722, 484), 222, "Условия доступа через VPN", false);
                    c.label(
                        267,
                        539,
                        660,
                        16,
                        MUTED,
                        self.gate.text().unwrap_or_else(|| match n {
                            Some(v) => route_hint(
                                v.pair,
                                v.virtual_dns,
                                v.dns_routes,
                                v.alternate_dns,
                                v.cores,
                            ),
                            None if bridge::target() != Ok(None) => {
                                "Нет отчёта. Обновите данные или перезапустите предпросмотр."
                            }
                            None if self.intent.is_err() => {
                                "Состояние запрета неизвестно. Откройте «Служба» → «Проверить установку»."
                            }
                            None => {
                                "Нажмите «Обновить». Если отчёта нет, сверьте версии окна и службы."
                            }
                        }),
                    );
                }
                1 | 2 => self.rules(c, &data),
                6 => self.service_page(c, &data),
                3 => {
                    c.label(267, 125, 665, -19, INK, "События редактора");
                    c.label(
                        267,
                        161,
                        660,
                        15,
                        MUTED,
                        "Последние 64 записи хранятся локально. События драйвера недоступны.",
                    );
                    if data.events.is_empty() {
                        c.label(267, 212, 655, 17, INK, "Изменений пока нет.")
                    }
                    for (n, e) in data.events.iter().skip(self.offset).take(7).enumerate() {
                        c.label(267, 207 + n as i32 * 42, 657, 16, INK, e)
                    }
                    self.pager(c, data.events.len(), 7);
                }
                _ => {
                    c.label(267, 127, 663, -20, INK, "Wi-Fi для прямого выхода");
                    c.label(
                        267,
                        168,
                        655,
                        16,
                        MUTED,
                        "Черновик для всех правил Direct. Смена выбора не меняет сеть Windows.",
                    );
                    c.label(267, 202, 655, -17, TEAL, chosen);
                    c.label(267, 225, 655, 14, MUTED, &data.wifi);
                    self.button(c, 20, (267, 250), 209, "Выбрать адаптер", true);
                    self.button(c, 21, (490, 250), 160, "Снять выбор", false);
                    c.label(267, 327, 655, -19, INK, "Хранение и восстановление");
                    c.label(
                        267,
                        366,
                        655,
                        16,
                        MUTED,
                        if bridge::target().ok().flatten().is_some() {
                            r"Тестовые правила  •  %LOCALAPPDATA%\VpnGuardPreview\draft.txt"
                        } else {
                            r"Правила и журнал  •  %LOCALAPPDATA%\VpnGuard\draft.txt"
                        },
                    );
                    c.label(
                        267,
                        400,
                        655,
                        16,
                        MUTED,
                        "Точки восстановления нет. Настройки Windows не менялись.",
                    );
                    c.label(
                        267,
                        433,
                        655,
                        16,
                        MUTED,
                        "Для автономного Direct нужны проверенные DNS и привязка интерфейса.",
                    );
                    self.button(c, 49, (498, 501), 209, "Профиль TCP", false);
                    self.button(c, 22, (267, 501), 213, "Очистить журнал", false);
                }
            }
        }
        if let Some((r, _)) = self.focus.and_then(|i| self.buttons.get(i)) {
            // SAFETY: user mode. Paint DC and rectangle valid for this call.
            unsafe {
                DrawFocusRect(c.0, r);
            }
        }
    }
}
impl App {
    fn service_page(&mut self, c: &Canvas, d: &Draft) {
        let status = match self.intent {
            _ if self.refresh.is_some() => "Ожидаем свежий ответ службы…".into(),
            Ok(s) => format!(
                "Ответ службы   ·   Редакция {}   ·   Правил {}   ·   {}",
                s.revision,
                s.count,
                if s.writable {
                    "Запись разрешена"
                } else {
                    "Только чтение"
                }
            ),
            Err(Error::Unavailable) if bridge::target() == Ok(None) => {
                "Нет ответа службы. Нажмите «Проверить установку».".into()
            }
            Err(e) => e.text().to_owned(),
        };
        if bridge::target() == Ok(None) {
            let elevated = super::setup::admin();
            c.label(
                265,
                119,
                650,
                -20,
                INK,
                "Служба Windows   /   запрет по пути",
            );
            self.button(c, 48, (717, 108), 212, "Проверить установку", false);
            c.label(265, 155, 665, 16, MUTED, &status);
            if elevated {
                self.button(c, 41, (265, 192), 223, "Установить / запустить", true);
                self.button(c, 42, (503, 192), 171, "Перезапустить", false);
                self.button(c, 43, (689, 192), 192, "Удалить службу", false);
            } else {
                self.button(c, 40, (265, 192), 296, "Открыть от администратора", true);
            }
            let heading = match self.installed.as_ref() {
                Some(active) => format!("Запрет в WFP   ·   {}", recovery::label(active)),
                None => "Выбор для установки запрета".into(),
            };
            c.label(265, 249, 670, -19, INK, &heading);
            let path = block_path(d);
            let vpn = path.is_some_and(|(_, vpn)| vpn);
            c.label(
                265,
                282,
                666,
                16,
                MUTED,
                self.installed
                    .as_ref()
                    .map(|l| l.path.as_str())
                    .or(path.map(|p| p.0))
                    .unwrap_or("Для проверки и снятия запрета выбирать EXE не нужно."),
            );
            let (msg, color) = match self.block {
                _ if self.intent.is_err() => (UNKNOWN_BLOCK, 0x964711),
                Some(true) if self.installed.as_ref().is_some_and(|l| l.vpn) => (
                    "WFP подтвердил 4 запрета по пути • Выход через VPN тоже закрыт.",
                    INK,
                ),
                Some(true) => ("WFP подтвердил 4 запрета по пути • VPN не проверен", INK),
                Some(false) => (
                    "Объекты запрета пути отсутствуют • Доступ к сети не проверен",
                    MUTED,
                ),
                None => (
                    "Запрет не проверен • Неизвестно, действует ли блокировка.",
                    0x964711,
                ),
            };
            c.label(265, 312, 668, -17, color, msg);
            self.button(c, 1, (265, 350), 152, "Приложения", false);
            if elevated {
                if self.installed.is_none() {
                    self.button(
                        c,
                        44,
                        (428, 350),
                        154,
                        if vpn {
                            "Закрыть сеть"
                        } else {
                            "Применить"
                        },
                        true,
                    );
                }
                self.button(c, 45, (593, 350), 143, "Проверить", false);
                self.button(c, 46, (747, 350), 152, "Снять запрет", false);
            }
            c.label(
                265,
                409,
                668,
                15,
                MUTED,
                match self.intent {
                    _ if self.refresh.is_some() => "Дождитесь ответа службы.",
                    Err(_) if !elevated => {
                        "Нажмите «Проверить установку». Для снятия нужны права администратора."
                    }
                    Err(_) => "После восстановления связи нажмите «Обновить», затем «Проверить».",
                    Ok(_) if !elevated => {
                        "Для проверки и снятия выберите «Открыть от администратора»."
                    }
                    Ok(s) if !s.writable => {
                        "Нужны учётная запись владельца журнала и права администратора."
                    }
                    Ok(_) => block_hint(self.block),
                },
            );
            c.label(
                265,
                451,
                665,
                -18,
                INK,
                "Журнал правил • без изменения фильтров",
            );
            self.button(c, 30, (265, 488), 195, "Сохранить набор", false);
            self.button(c, 31, (475, 488), 138, "Отозвать", false);
            self.button(c, 32, (628, 488), 196, "Восстановить", false);
            c.label(
                265,
                544,
                670,
                15,
                MUTED,
                "Перед удалением службы снимите запрет. Черновики сохранятся.",
            );
            return;
        }
        c.label(265, 126, 665, -21, INK, "Изолированный процесс службы");
        c.label(265, 171, 668, -16, TEAL, &status);
        c.label(
            265,
            211,
            674,
            16,
            INK,
            &format!(
                "Правил в редакторе — {}. Сохранение заменит весь набор в журнале службы.",
                d.rules.len()
            ),
        );
        c.label(
            265,
            242,
            670,
            16,
            MUTED,
            "Запись доступна владельцу с правами администратора или в тестовом режиме.",
        );
        self.button(c, 30, (265, 287), 195, "Сохранить набор", true);
        self.button(c, 31, (475, 287), 138, "Отозвать", false);
        self.button(c, 32, (628, 287), 196, "Восстановить", false);
        c.label(
            265,
            350,
            671,
            15,
            MUTED,
            if self.intent.is_ok_and(|s| s.recoverable) {
                "Предыдущий набор можно восстановить отдельной редакцией."
            } else {
                "Предыдущий набор недоступен."
            },
        );
        c.label(
            265,
            405,
            666,
            -19,
            0x964711,
            if self.intent.is_ok() {
                "К сети не применено"
            } else {
                "Нет подтверждения применения"
            },
        );
        c.label(
            265,
            445,
            667,
            16,
            MUTED,
            "Нет проверенного барьера WFP, маршрута TUN и доказательств DNS.",
        );
        self.button(c, 33, (265, 502), 192, "Применить к сети", false);
        self.button(c, 6, (474, 502), 196, "Проверить связь", false);
    }
    fn pager(&mut self, c: &Canvas, total: usize, step: usize) {
        if self.offset > 0 {
            self.button(c, 14, (267, 522), 102, "Назад", false)
        }
        if total > 0 {
            c.label(
                405,
                530,
                160,
                15,
                MUTED,
                &format!(
                    "{}–{} из {}",
                    self.offset + 1,
                    total.min(self.offset + step),
                    total
                ),
            )
        }
        if self.offset + step < total {
            self.button(c, 15, (592, 522), 107, "Дальше", false)
        }
    }
    fn rules(&mut self, c: &Canvas, d: &Draft) {
        let held = self.page == 2;
        let rows: Vec<_> = d
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| !held || r.hold)
            .collect();
        c.label(
            265,
            127,
            470,
            -20,
            INK,
            if held {
                "Отложенные правила"
            } else {
                "Черновики правил"
            },
        );
        if !held {
            self.button(c, 16, (781, 120), 163, "Добавить EXE", true)
        }
        c.label(
            265,
            177,
            682,
            15,
            MUTED,
            if held {
                "Изменённый или недоступный EXE требует повторной регистрации."
            } else {
                "Нажмите на имя для просмотра отпечатка. Выбор «Только VPN» не даёт доступа через VPN."
            },
        );
        if rows.is_empty() {
            c.label(
                265,
                256,
                665,
                -21,
                INK,
                if held {
                    "Нет записей в карантине"
                } else {
                    "Добавьте первое приложение"
                },
            );
            c.label(
                265,
                300,
                661,
                16,
                MUTED,
                if held {
                    "Кнопка «Обновить» повторно сверяет сохранённые файлы."
                } else {
                    "Начальный режим — только VPN. Затем можно выбрать Direct или запрет."
                },
            );
            c.label(
                265,
                333,
                665,
                16,
                MUTED,
                "Карантин действует в редакторе. Блокировка трафика не подтверждена.",
            );
        }
        for (n, (i, r)) in rows.iter().skip(self.offset).take(4).enumerate() {
            let y = 218 + n as i32 * 73;
            let base = 100 + *i * 5;
            self.button(c, base, (265, y), 220, r.name(), false);
            if r.hold {
                self.button(c, base + 3, (496, y), 181, "Сверить заново", true)
            } else {
                self.button(c, base + 1, (496, y), 157, r.mode.title(), true);
                self.button(c, base + 2, (663, y), 130, "Карантин", false)
            }
            self.button(c, base + 4, (811, y), 124, "Удалить", false);
            c.label(
                268,
                y + 43,
                660,
                14,
                if r.hold { 0xa34b00 } else { MUTED },
                if r.hold {
                    "Карантин  •  Требуется подтверждение файла"
                } else if r.mode == Mode::Direct {
                    "Direct недоступен  •  Нет доказательств сети и DNS"
                } else {
                    "Черновик  •  Запрет может действовать. Сверьте путь в разделе «Служба»."
                },
            );
        }
        self.pager(c, rows.len(), 4)
    }
}
fn dialog(h: HWND, msg: &str, confirm: bool) -> bool {
    // SAFETY: user mode. Strings and owner window remain live for the modal call.
    unsafe {
        MessageBoxW(
            h,
            w(msg).as_ptr(),
            w("VPN Guard").as_ptr(),
            if confirm {
                MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION
            } else {
                MB_OK | MB_ICONINFORMATION
            },
        ) == IDYES
    }
}
fn details(r: &Rule, publisher: &str, wifi: &str) -> String {
    format!(
        "{}\n\nИздатель текущего файла (локальная проверка без отзыва)  •  {publisher}\nSID сеанса  •  {}\nWi-Fi  •  {}\nРежим  •  {}\nСохранённый ID  •  {:024x}\nSHA-256 черновика\n{}\n\nПолитика Windows не изменяется.",
        r.path,
        sid().as_deref().unwrap_or("нет данных"),
        if wifi.is_empty() {
            "не выбран"
        } else {
            wifi
        },
        r.mode.title(),
        r.id,
        r.hash
    )
}
fn save(mut d: Draft, event: &str) -> Result<(), &'static str> {
    if !event.is_empty() {
        d.log(event)
    }
    APP.with_borrow_mut(|a| {
        let s = a.store.as_mut().ok_or("Хранилище недоступно.")?;
        s.save(d).map_err(|_| {
            "Запись отклонена. Проверьте доступ и перезапустите окно, если черновик изменён другой копией."
        })?;
        a.offset = 0;
        a.focus = None;
        a.gate=Default::default();
        a.refresh=None;
        a.block=None; a.installed=None;
        a.warning = event.to_string();
        Ok(())
    })
}
fn edit(h: HWND, id: usize) -> Result<(), &'static str> {
    let mut d = APP
        .with_borrow(|a| a.store.as_ref().map(|s| s.data.clone()))
        .ok_or("Не удалось прочитать draft.txt. Исходный файл сохранён.")?;
    match id {
        16 => {
            let Some(path) = choose(h, true)? else {
                return Ok(());
            };
            if d.rules.len() >= 128 {
                return Err("Не более 128 приложений.");
            }
            if d.rules
                .iter()
                .any(|r| r.path.to_lowercase() == path.to_lowercase())
            {
                return Err("У этого файла уже есть правило.");
            }
            let (id, hash, publisher) = inspect(&path, true)
                .ok_or("Нужен доступный локальный EXE до 128 МиБ без ссылок.")?;
            let r = Rule {
                path,
                id,
                hash,
                mode: Mode::Vpn,
                hold: false,
            };
            if dialog(
                h,
                &format!(
                    "{}\n\nСохранить черновик?",
                    details(&r, &publisher, &d.wifi)
                ),
                true,
            ) {
                d.rules.insert(0, r);
                save(d, "Приложение добавлено")?
            }
        }
        20 => {
            let links = APP.with_borrow(|a| a.p.wifi.clone());
            if links.is_empty() {
                return Err("Windows не сообщила об адаптерах Wi-Fi.");
            }
            for (name, up, guid) in links {
                if dialog(
                    h,
                    &format!(
                        "Выбрать «{name}» для черновиков Direct?\nGUID  •  {guid}\nСостояние  •  {}\n\n«Нет» пропускает этот адаптер. Подключение не изменится.",
                        if up {
                            "подключён"
                        } else {
                            "отключён"
                        }
                    ),
                    true,
                ) {
                    d.wifi = guid;
                    return save(d, "Изменён выбор Wi-Fi");
                }
            }
        }
        21 => {
            d.wifi.clear();
            save(d, "Выбор Wi-Fi снят")?
        }
        22 => {
            if dialog(h, "Удалить локальную историю редактора?", true)
            {
                d.events.clear();
                save(d, "")?
            }
        }
        100.. => {
            let i = (id - 100) / 5;
            let r = d.rules.get_mut(i).ok_or("Обновите список.")?;
            match (id - 100) % 5 {
                0 => {
                    let publisher = inspect(&r.path, true)
                        .map(|p| p.2)
                        .unwrap_or_else(|| "файл недоступен".into());
                    dialog(h, &details(r, &publisher, &d.wifi), false);
                }
                1 if !r.hold => {
                    let next = r.mode.next();
                    if dialog(
                        h,
                        &format!(
                            "{}\n\n{} → {}\n\nСменить режим черновика? Соединения не изменятся. Прямой выход требует подтверждённых сети, образа и DNS.",
                            r.name(),
                            r.mode.title(),
                            next.title()
                        ),
                        true,
                    ) {
                        r.mode = next;
                        save(d, "Изменён режим приложения")?
                    }
                }
                2 => {
                    r.hold = true;
                    save(d, "Правило помещено в карантин")?
                }
                3 => {
                    let (file, hash, publisher) =
                        inspect(&r.path, true).ok_or("Файл недоступен. Карантин сохранён.")?;
                    let old = r.hash.clone();
                    r.id = file;
                    r.hash = hash;
                    r.hold = false;
                    r.mode = Mode::Vpn;
                    if dialog(
                        h,
                        &format!(
                            "Прежний SHA-256\n{old}\n\n{}\n\nЗарегистрировать заново в режиме «Только VPN»?",
                            details(r, &publisher, &d.wifi)
                        ),
                        true,
                    ) {
                        save(d, "Файл зарегистрирован заново")?
                    }
                }
                4 if dialog(
                    h,
                    &format!(
                        "Удалить черновик для {}?\n\nТекущие соединения не закроются. После удаления в проекте политики остаётся режим по умолчанию «Только VPN».",
                        r.name()
                    ),
                    true,
                ) =>
                {
                    d.rules.remove(i);
                    save(d, "Правило удалено")?
                }
                _ => {}
            }
        }
        _ => {}
    }
    Ok(())
}
thread_local! {static SCAN:RefCell<Option<std::thread::JoinHandle<Option<Draft>>>>=const{RefCell::new(None)};}
fn scan() {
    let data = APP.with_borrow_mut(|a| {
        a.p = Probe::read();
        if a.busy {
            return None;
        }
        let d = a.store.as_ref()?.data.clone();
        if d.rules.is_empty() {
            return None;
        }
        a.busy = true;
        Some(d)
    });
    if let Some(mut d) = data {
        let job = std::thread::Builder::new().spawn(move || {
            let mut changed = false;
            for r in &mut d.rules {
                if !r.hold {
                    changed |= r.observe(inspect(&r.path, false).map(|v| (v.0, v.1)));
                }
            }
            changed.then_some(d)
        });
        match job {
            Ok(job) => SCAN.set(Some(job)),
            Err(_) => APP.with_borrow_mut(|a| {
                a.busy = false;
                a.warning = "Не удалось проверить файлы".into()
            }),
        }
    }
}
fn poll() {
    if !SCAN.with_borrow(|s| s.as_ref().is_some_and(|j| j.is_finished())) {
        return;
    }
    APP.with_borrow_mut(|a| a.busy = false);
    let Some(job) = SCAN.take() else { return };
    match job.join() {
        Ok(Some(d)) => {
            if save(d, "Файлы изменены или недоступны. Карантин.").is_err()
            {
                APP.with_borrow_mut(|a| {
                    a.gate = Default::default();
                    a.refresh = None;
                    a.store = None;
                    a.block = None;
                    a.installed = None;
                    a.warning = "Ошибка записи".into()
                })
            }
        }
        Ok(None) => APP.with_borrow_mut(|a| a.warning = "Сверка файлов завершена".into()),
        Err(_) => APP.with_borrow_mut(|a| a.warning = "Проверка прервана".into()),
    }
}
const UNKNOWN_BLOCK: &str = "Состояние запрета неизвестно. Прежние фильтры могли остаться.";

fn route_hint(
    pair: guard_runtime::network::Pair,
    dns: u8,
    routes: u8,
    alternate: bool,
    cores: u8,
) -> &'static str {
    use guard_runtime::network::Pair::*;
    match pair {
        Missing => "Сверьте маршруты IPv4 и IPv6 в режиме TUN и нажмите «Обновить».",
        Split => "Проверьте, что v2rayN использует один адаптер TUN для IPv4 и IPv6.",
        Replaced => "Сверьте адаптер TUN в v2rayN и заново откройте «Условия доступа через VPN».",
        Same if dns != 3 => "Проверьте, заданы ли DNS на адаптере TUN для IPv4 и IPv6.",
        Same if routes != 3 => "Сверьте путь к каждому DNS с адаптером TUN для IPv4 и IPv6.",
        Same if alternate => {
            "Проверьте резервные DNS на других адаптерах. Их наличие не доказывает утечку."
        }
        Same if cores & 3 == 0 => {
            "Проверьте запуск Xray или sing-box в v2rayN, затем нажмите «Обновить»."
        }
        Same => "Маршрут не подтверждает защиту. Нет свежих данных о причине.",
    }
}

fn review_error(e: Error, preview: bool) -> String {
    let reason = match e {
        Error::Unavailable if preview => {
            "Нет ответа процесса предпросмотра.\n\nСостояние запрета неизвестно. Перезапустите предпросмотр."
        }
        Error::Unavailable => {
            return format!(
                "Допуск TUN закрыт. Нет свежего ответа службы.\n\n{UNKNOWN_BLOCK}\nОткройте «Служба» → «Проверить установку»."
            );
        }
        Error::Access if !preview => {
            "Проверка недоступна. Нужны права администратора и служба с поддержкой блокировки. В тестовой ВМ откройте «Служба» → «Проверить установку»."
        }
        Error::Conflict => {
            "Во время проверки изменились данные. Нажмите «Обновить» и повторите проверку при стабильном подключении."
        }
        Error::Unverified | Error::Invalid => {
            "Правило не подтверждено. Сверьте путь, режим «Только VPN» и отпечаток EXE с сохранённым правилом."
        }
        _ => e.text(),
    };
    format!("Допуск TUN закрыт. {reason}")
}

fn block_hint(present: Option<bool>) -> &'static str {
    match present {
        Some(true) => "«Снять запрет» работает и без EXE. Проверьте путь в подтверждении.",
        Some(false) => "Откройте новое соединение. Если связи нет и у других, см. «Диагностика».",
        None => "Запрет по пути включает VPN и может разорвать открытые TCP-соединения.",
    }
}

const LOCK_NOTICE: &str = "WFP • 4 запрета. Допуска через VPN нет.";
const BLOCK_NOTICE: &str = "Block установлен. Повторное чтение подтвердило 4 фильтра WFP.";
const REMOVE_NOTICE: &str = "Block снят для пути EXE. Откройте новое соединение.";

// A past operation can outlive the filters, selected path and service session.
fn header_notice(event: &str) -> &str {
    match event {
        LOCK_NOTICE | BLOCK_NOTICE | REMOVE_NOTICE => "Операция WFP записана в журнал",
        _ => event,
    }
}

const RECONNECT: &str = "Объекты Block отсутствуют в WFP.\n\nОткройте новое соединение или перезапустите приложение. Разорванные TCP-соединения не восстановятся.\n\nЕсли связи нет и у других программ, возможен общий запрет или сбой сети. Откройте «Диагностика» → «Обновить». Проверка одного пути не определяет причину.";

fn overview(connected: bool, block: Option<bool>, preview: bool, pending: bool) -> &'static str {
    match (preview, connected, block) {
        (true, _, _) => "Предпросмотр. Состояние системной службы не проверяется.",
        _ if pending => "Ждём ответа службы. Состояние запрета пока неизвестно.",
        (_, false, _) => "Нет проверенного ответа службы. Прежние запреты могут сохраняться.",
        (_, _, Some(true)) => {
            "Служба ответила. Действует запрет для одного пути. См. раздел «Служба»."
        }
        (_, _, Some(false)) => "Служба ответила. Фильтры запрета для пути отсутствуют.",
        (_, _, None) => "Служба ответила. Запреты не проверены. Откройте раздел «Служба».",
    }
}

fn block_path(d: &Draft) -> Option<(&str, bool)> {
    match d.rules.as_slice() {
        [r] if matches!(r.mode, Mode::Block | Mode::Vpn) && guard_runtime::block_path(&r.path) => {
            Some((&r.path, r.mode == Mode::Vpn))
        }
        _ => None,
    }
}
fn lock_request((path, vpn): (&str, bool), rev: u64, action: Barrier) -> Request {
    if vpn {
        Request::VpnLock(rev, action, path.into())
    } else {
        Request::Block(rev, action, path.into())
    }
}
fn read_block(s: Status, path: (&str, bool)) -> Result<bool, Error> {
    if !s.writable || bridge::target() != Ok(None) {
        return Err(Error::Access);
    }
    let check = |action| request(None, &lock_request(path, s.revision, action));
    match check(Barrier::Check) {
        Ok(_) => Ok(true),
        Err(Error::Inventory) => check(Barrier::CheckEmpty).map(|_| false),
        Err(e) => Err(e),
    }
}
fn system_action(h: HWND, id: usize) -> Result<(), &'static str> {
    use super::setup::{self, Action};
    if bridge::target() != Ok(None) {
        return Err("Недоступно в тестовом процессе.");
    }
    if id == 40 {
        setup::elevate(h)?;
        // SAFETY: user mode. Close this window only after Windows accepted
        // elevation. Post rather than destroy the owner during a callback.
        unsafe {
            PostMessageW(h, WM_CLOSE, 0, 0);
        }
        return Ok(());
    }
    if !setup::admin() {
        return Err(Error::Access.text());
    }
    if id <= 43 {
        let (act, msg) = match id {
            41 => (
                Action::Install,
                "Установить или запустить службу VPN Guard Block? Только для изолированной ВМ с точкой восстановления. Копия программы в Program Files будет запускаться автоматически от LocalSystem. Фильтры не добавляются. Защита VPN не включается.",
            ),
            42 => (
                Action::Restart,
                "Перезапустить службу? Постоянные фильтры Block останутся в Windows.",
            ),
            _ => (
                Action::Remove,
                "Удалить службу, её файл и журнал HKLM после проверки очистки WFP? Локальные черновики сохранятся.",
            ),
        };
        if dialog(h, msg, true) {
            let result = pending::wait(move || setup::manage(act), || pump(None))
                .ok_or("Нет результата операции. Проверьте установку.")??;
            dialog(h, result, false);
        }
        return Ok(());
    }
    pending::wait(setup::verify_running, || pump(None)).ok_or(UNKNOWN_BLOCK)??;
    let s = current_status(APP.with_borrow(|a| a.intent)).map_err(recovery::explain)?;
    if !s.writable {
        return Err(recovery::explain(Error::Access));
    }
    if matches!(id, 45 | 46) {
        return recovery::show(h, s, id == 46);
    }
    if id != 44 {
        return Err("Неизвестная команда.");
    }
    if ipc(move || recovery::inspect(s))
        .map_err(recovery::explain)?
        .is_some()
    {
        return Err(
            "Для другого запрета нет места. Сверьте путь через «Проверить» и при необходимости снимите прежний запрет.",
        );
    }
    let (d, busy) = APP.with_borrow(|a| (a.store.as_ref().map(|s| s.data.clone()), a.busy));
    let d = d.ok_or(Error::Storage.text())?;
    let target=block_path(&d).ok_or(r"Нужен один EXE с режимом «Только VPN» или «Запрет» в C:\Windows\System32 или C:\Program Files. Поддерживаются пути из латиницы, цифр, пробелов и знаков ._-().")?;
    let (path, vpn) = target;
    if busy {
        return Err("Идёт проверка EXE. Повторите после её окончания.");
    }
    let warning = if vpn {
        "«Только VPN» запрещает и выход через VPN. Допуска TUN нет. В испытании JoinCheck оба открытых TCP-соединения выбранного EXE разорвались. Прекращение всех потоков не гарантировано."
    } else {
        "Открытые TCP-соединения могут разорваться. Прекращение всех потоков не гарантировано."
    };
    let policy =
        bridge::prepare(&d).map_err(|_| "Проверьте файл и карантин. Применение запрещено.")?;
    if !dialog(
        h,
        &format!(
            "Только изолированный стенд. Заменить журнал службы и заблокировать новые соединения IPv4 и IPv6 по пути для всех пользователей?\n\n{path}\n\n{warning}\n\nЗамена файла и перезапуск службы запрет не снимут. Для отмены нажмите «Снять запрет», даже если файл удалён. Защита VPN не подтверждена."
        ),
        true,
    ) {
        return Ok(());
    }
    // A modal dialog may outlive the observed SCM configuration and journal.
    pending::wait(setup::verify_running, || pump(None)).ok_or(UNKNOWN_BLOCK)??;
    current_status(Ok(s)).map_err(recovery::explain)?;
    let saved = ipc(move || request(None, &Request::Save(s.revision, policy)))
        .map_err(recovery::explain)?;
    let cmd = lock_request(target, saved.revision, Barrier::Install);
    let updated=ipc(move||request(None,&cmd)).map_err(|_|"Редакция сохранена. Установка фильтров не подтверждена. Нажмите «Проверить» после восстановления связи.")?;
    let key = path.to_owned();
    if !ipc(move || read_block(updated, (&key, vpn))).map_err(recovery::explain)? {
        return Err(Error::Inventory.text());
    }
    let message = if vpn { LOCK_NOTICE } else { BLOCK_NOTICE };
    let _ = save(d, message);
    dialog(h, message, false);
    Ok(())
}
// A successful status request can precede a broken connection during the WFP query.
fn checked_status(
    status: Result<Status, Error>,
    check: Option<Result<bool, Error>>,
) -> (Result<Status, Error>, Option<bool>) {
    match (status, check) {
        (Err(e), _) => (Err(e), None),
        (_, Some(Err(Error::Unavailable))) => (Err(Error::Unavailable), None),
        (_, result) => (status, result.and_then(Result::ok)),
    }
}

fn query_snapshot() -> Snapshot {
    let result = (|| {
        let pid = bridge::target()?;
        let s = request(pid, &Request::Status)?;
        let network = match guard_runtime::network_status(pid, s.revision) {
            Err(Error::Unavailable) => return Err(Error::Unavailable),
            other => other.ok(),
        };
        let check = if pid.is_none() && s.writable && super::setup::admin() {
            Some(recovery::inspect(s))
        } else {
            None
        };
        let (intent, block) = checked_status(
            Ok(s),
            check
                .as_ref()
                .map(|r| r.as_ref().map(Option::is_some).map_err(|e| *e)),
        );
        Ok((
            intent?,
            network,
            block,
            check.and_then(Result::ok).flatten(),
        ))
    })();
    match result {
        Ok((s, network, block, installed)) => Snapshot {
            intent: Ok(s),
            network,
            block,
            installed,
        },
        Err(e) => Snapshot {
            intent: Err(e),
            network: None,
            block: None,
            installed: None,
        },
    }
}

fn invalidate() {
    APP.with_borrow_mut(|a| {
        a.gate = Default::default();
        a.refresh = None;
        a.intent = Err(Error::Unavailable);
        a.block = None;
        a.installed = None;
        a.network = None;
    })
}
fn refresh_service() {
    invalidate();
    APP.with_borrow_mut(|a| {
        a.refresh = pending::spawn(query_snapshot);
    })
}

fn poll_service() -> bool {
    APP.with_borrow_mut(|a| {
        let Some(result) = pending::poll(&mut a.refresh, std::time::Instant::now()) else {
            return false;
        };
        if let Ok(snapshot) = result {
            a.intent = snapshot.intent;
            a.block = snapshot.block;
            a.installed = snapshot.installed;
            a.network = snapshot.network;
            if a.page == 4 && a.network.is_some() {
                a.gate.start(a.intent, a.store.as_ref());
            }
        }
        a.gate.finish_start();
        true
    })
}

// Explicit commands remain serialized by IN_ACTION. No HWND or UI borrow
// crosses the worker boundary. Dispatch input/paint while the pipe waits.
fn pump(dialog: Option<HWND>) -> bool {
    // SAFETY: user mode. No wait handles. Messages live on this thread's stack;
    // dispatch is synchronous and the optional dialog defers destruction.
    unsafe {
        MsgWaitForMultipleObjectsEx(0, null(), 20, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        let mut msg = zeroed();
        for _ in 0..32 {
            if PeekMessageW(&mut msg, 0, 0, 0, PM_REMOVE) == 0 {
                break;
            }
            if msg.message == WM_QUIT {
                PostQuitMessage(msg.wParam as i32);
                return false;
            }
            if dialog.is_some_and(|h| IsDialogMessageW(h, &msg) != 0) {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    true
}
fn ipc<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    let start = std::time::Instant::now();
    let result = pending::wait(f, || pump(None)).ok_or(Error::Unavailable)?;
    if start.elapsed() >= pending::MAX_AGE {
        return Err(Error::Unavailable);
    }
    result
}

fn current_status(previous: Result<Status, Error>) -> Result<Status, Error> {
    let s = ipc(|| request(bridge::target()?, &Request::Status))?;
    if previous.is_ok_and(|old| old != s) {
        return Err(Error::Conflict);
    }
    Ok(s)
}
fn service_action(h: HWND, id: usize) -> Result<(), Error> {
    let pid = bridge::target()?;
    let (s, d, busy) =
        APP.with_borrow(|a| (a.intent, a.store.as_ref().map(|s| s.data.clone()), a.busy));
    let s = current_status(s)?;
    if !s.writable {
        return Err(Error::Access);
    }
    let rev = s.revision;
    let (req,msg) = match id {
        30 => {
            if busy { return Err(Error::Conflict); }
            let d=d.ok_or(Error::Storage)?;
            let p=bridge::prepare(&d)?;
            if p.rules.is_empty() { return Err(Error::Invalid); }
            let count=p.rules.len();
            let summary=format!("Заменить набор службы? Правил в новой редакции — {count}. Передаются отпечатки, режимы и выбор адаптера.");
            (Request::Save(rev,p),summary)
        }
        31 => (Request::Revoke(rev),"Отозвать весь набор правил из журнала службы? Эта кнопка не снимает запрет сети. Черновики сохранятся.".to_owned()),
        32 => (Request::Restore(rev),"Восстановить предыдущий набор службы? Локальные черновики останутся прежними.".to_owned()),
        _ => (Request::Apply(rev),"Запросить применение сохранённой редакции? Без доказательств защита останется неподтверждённой.".to_owned())
    };
    if !dialog(
        h,
        &format!(
            "{msg}\n\nТекущая редакция — {rev}. Эта операция с журналом не меняет фильтры WFP."
        ),
        true,
    ) {
        return Ok(());
    }
    let result = ipc(move || request(pid, &req));
    APP.with_borrow_mut(|a| {
        a.intent = result;
        a.block = None;
        a.installed = None;
        a.network = None
    });
    let updated = result?;
    let event = match id {
        31 => format!("Набор отозван. Редакция {}", updated.revision),
        32 => format!("Набор восстановлен. Редакция {}", updated.revision),
        _ => format!("Служба сохранила редакцию {}", updated.revision),
    };
    // The IPC acknowledgement is authoritative even if the local log cannot be updated.
    let local = APP.with_borrow(|a| {
        if a.busy {
            None
        } else {
            a.store.as_ref().map(|s| s.data.clone())
        }
    });
    if local.is_none_or(|d| save(d, &event).is_err()) {
        APP.with_borrow_mut(|a| a.warning = format!("{event}. Нет записи в журнале GUI."));
    }
    Ok(())
}
// Native pickers and MessageBox pump a nested message loop. Even a disabled
// owner can receive posted input, timers and WM_CLOSE during that interval.
thread_local! { static IN_ACTION: Cell<bool> = const { Cell::new(false) }; }
fn action(h: HWND, id: usize) {
    if IN_ACTION.replace(true) {
        return;
    }
    APP.with_borrow_mut(|a| a.gate = Default::default());
    if matches!(id, 30..=33 | 40..=49 | 11) {
        // A retired snapshot must never overwrite a later action.
        APP.with_borrow_mut(|a| {
            a.refresh = None;
            a.block = None;
            a.installed = None;
            a.network = None;
        });
        // SAFETY: user mode. h is the active owner; no stored pointer.
        unsafe {
            InvalidateRect(h, null(), 0);
        }
    }
    perform_action(h, id);
    if matches!(id, 4 | 10) {
        APP.with_borrow_mut(|a| a.gate.requested = a.page == 4);
    }
    IN_ACTION.set(false);
}
fn perform_action(h: HWND, id: usize) {
    if matches!(id, 4 | 10) {
        let inv = guard_runtime::inventory::Inventory::read();
        APP.with_borrow_mut(|a| a.inventory = inv);
    }
    if matches!(id, 0 | 4 | 6 | 10) {
        refresh_service()
    }

    match id {
        0..=6 => APP.with_borrow_mut(|a| {
            a.page = id;
            a.offset = 0;
            a.focus = None
        }),
        10 => scan(),
        50 | 51 => {
            refresh_service();
            APP.with_borrow_mut(|a| {
                a.focus = a.buttons.iter().position(|(_, button)| *button == id);
                if id == 50 {
                    a.gate.requested = true;
                    a.gate.details = Some(gate_view::Details::Waiting);
                    if a.refresh.is_none() {
                        a.gate.finish_start();
                    }
                }
            });
        }
        49 => {
            invalidate();
            tcp::open(h);
            refresh_service()
        }
        47 => {
            invalidate();
            let status = ipc(|| request(bridge::target()?, &Request::Status));
            let (intent, path) = APP.with_borrow(|a| {
                let path = a
                    .store
                    .as_ref()
                    .and_then(|s| block_path(&s.data))
                    .filter(|(_, vpn)| *vpn)
                    .map(|(p, _)| p.to_owned());
                (status, path)
            });
            let preview = bridge::target() != Ok(None);
            let msg = match (intent, path) {
                (Err(e), _) => review_error(e, preview),
                (Ok(s), Some(path)) if s.revision > 0 && s.count == 1 => match bridge::target()
                    .and_then(|pid| ipc(move||guard_runtime::vpn_review(pid,s.revision,&path)))
                {
                    Ok(snapshot) => review_display::Evidence::from(snapshot).details(|| snapshot.describe()),
                    Err(e) => review_error(e, preview),
                },
                (Ok(_), None) => "Допуск TUN закрыт. В «Приложения» нужен один допустимый EXE в режиме «Только VPN». Для снятия запрета выбор EXE не нужен. В основном окне откройте «Служба» с правами администратора под учётной записью владельца журнала.".to_owned(),
                (Ok(_), Some(_)) => "Допуск TUN закрыт. В «Служба» проверьте число правил. Нужен один совпадающий EXE в журнале и редакторе. «Сохранить набор» заменяет текущий набор правил и не разрешает трафик.".to_owned(),
            };
            dialog(h, &msg, false);
            refresh_service()
        }
        48 => {
            let report = pending::wait(super::setup::readiness, || pump(None))
                .unwrap_or_else(|| "Нет результата проверки.".into());
            dialog(h, &report, false);
            refresh_service();
        }
        40..=46 => {
            if let Err(e) = system_action(h, id) {
                dialog(h, e, false);
            }
            refresh_service();
            APP.with_borrow_mut(|a| a.p = Probe::read());
        }
        30..=33 => {
            if let Err(e) = service_action(h, id) {
                refresh_service();
                dialog(
                    h,
                    if e == Error::Invalid {
                        "Проверьте EXE, карантин, дубликаты и Wi-Fi для Direct. Пустой набор отзывается кнопкой «Отозвать»."
                    } else {
                        e.text()
                    },
                    false,
                );
            }
        }
        11 => {
            let path = root().and_then(|p| {
                let path = p.join(format!("diagnostics-{}.json", super::timestamp()));
                use std::io::Write;
                let report = pending::wait(super::report, || pump(None))
                    .ok_or_else(|| std::io::Error::other("report"))?;
                std::fs::File::create_new(&path)?.write_all(report.as_bytes())?;
                Ok(path)
            });
            refresh_service();
            dialog(
                h,
                &path.map_or_else(
                    |_| "Ошибка записи. Повторите через секунду.".into(),
                    |p| format!("Отчёт сохранён\n{}", p.display()),
                ),
                false,
            );
        }
        12 => match choose(h, false) {
            Ok(Some(path)) => {
                dialog(h, &policy(&path).0, false);
            }
            Err(e) => {
                dialog(h, e, false);
            }
            _ => {}
        },
        14 | 15 => APP.with_borrow_mut(|a| {
            let step = if a.page == 3 { 7 } else { 4 };
            a.offset = if id == 14 {
                a.offset.saturating_sub(step)
            } else {
                a.offset + step
            };
            a.focus = None
        }),
        _ => {
            if APP.with_borrow(|a| a.busy) {
                dialog(h, "Дождитесь окончания сверки файлов.", false);
            } else if let Err(e) = edit(h, id) {
                dialog(h, e, false);
            }
        }
    }
    // SAFETY: user mode. Window belongs to current message loop.
    unsafe {
        InvalidateRect(h, null(), 0);
    }
}
extern "system" fn proc(h: HWND, m: u32, wp: usize, lp: isize) -> isize {
    // SAFETY: user mode GUI thread. OS supplies HWND and message parameters. Painting pairs Begin/End,
    // and a temporary bitmap is deselected before releasing its DC. No references escape the callback.
    unsafe {
        match m {
            // Read-only automation barrier. A dispatched WM_NULL can return
            // from the nested IPC pump before a save has finished.
            0x8056 => isize::from(!IN_ACTION.get()),
            WM_CLOSE | WM_KEYDOWN | WM_LBUTTONDOWN | WM_LBUTTONUP | WM_TIMER if IN_ACTION.get() => {
                0
            }
            WM_CREATE => {
                SetTimer(h, 1, 100, None);
                SetTimer(h, 2, 10000, None);
                scan();
                refresh_service();
                0
            }
            WM_KILLFOCUS | WM_ACTIVATEAPP if m == WM_KILLFOCUS || wp == 0 => {
                if APP.with_borrow(|a| a.gate.details.is_some()) {
                    invalidate();
                    InvalidateRect(h, null(), 0);
                }
                DefWindowProcW(h, m, wp, lp)
            }
            WM_TIMER => {
                if wp == 2 && APP.with_borrow(|a| a.gate.details.is_some()) {
                    // This page shows a dated snapshot only. Closing it reads again.
                    return 0;
                }
                if wp == 2 {
                    refresh_service();
                    let view = APP.with_borrow(|a| a.page);
                    if view == 4 {
                        let inv = guard_runtime::inventory::Inventory::read();
                        APP.with_borrow_mut(|a| a.inventory = inv);
                    }
                    APP.with_borrow_mut(|a| a.p = Probe::read())
                } else {
                    let updated = poll_service() | APP.with_borrow_mut(|a| a.gate.poll());
                    if APP.with_borrow(|a| a.busy) {
                        poll()
                    } else if !updated {
                        return 0;
                    }
                }
                InvalidateRect(h, null(), 0);
                0
            }
            WM_PAINT => {
                let mut ps = zeroed();
                let dc = BeginPaint(h, &mut ps);
                let mem = CreateCompatibleDC(dc);
                let bmp = CreateCompatibleBitmap(dc, 1000, 620);
                let old = SelectObject(mem, bmp);
                APP.with_borrow_mut(|a| a.draw(&Canvas(mem)));
                BitBlt(dc, 0, 0, 1000, 620, mem, 0, 0, SRCCOPY);
                SelectObject(mem, old);
                DeleteObject(bmp);
                DeleteDC(mem);
                EndPaint(h, &ps);
                0
            }
            WM_LBUTTONDOWN | WM_LBUTTONUP => {
                let x = lp as i16 as i32;
                let y = (lp >> 16) as i16 as i32;
                let id = APP.with_borrow(|a| {
                    a.buttons
                        .iter()
                        .find(|(r, _)| x >= r.left && x < r.right && y >= r.top && y < r.bottom)
                        .map(|v| v.1)
                });
                if m == WM_LBUTTONDOWN {
                    APP.with_borrow_mut(|a| a.pressed = id);
                } else {
                    let pressed = APP.with_borrow_mut(|a| a.pressed.take());
                    if let Some(id) = id.filter(|_| pressed == id) {
                        action(h, id);
                    }
                }
                0
            }
            WM_KEYDOWN => {
                match wp {
                    9 => {
                        APP.with_borrow_mut(|a| {
                            a.focus = Some(a.focus.map_or(0, |i| (i + 1) % a.buttons.len().max(1)))
                        });
                        InvalidateRect(h, null(), 0);
                    }
                    13 | 32 => {
                        if let Some(id) =
                            APP.with_borrow(|a| a.focus.and_then(|i| a.buttons.get(i)).map(|v| v.1))
                        {
                            action(h, id)
                        }
                    }
                    27 if APP.with_borrow(|a| a.gate.details.is_some()) => action(h, 51),
                    116 => action(h, 10),
                    _ => {}
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(h, m, wp, lp),
        }
    }
}
pub fn run() {
    // SAFETY: user mode. Process module, class name and callback outlive the UI loop.
    // No pointers to Rust state are stored in the window.
    unsafe {
        let class = w("VpnGuardDashboard");
        let instance = GetModuleHandleW(null());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(proc),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            hCursor: LoadCursorW(0, IDC_ARROW),
            ..zeroed()
        };
        let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut r = RECT {
            left: 0,
            top: 0,
            right: 1000,
            bottom: 620,
        };
        AdjustWindowRect(&mut r, style, 0);
        let width = r.right - r.left;
        let height = r.bottom - r.top;
        if RegisterClassW(&wc) == 0
            || CreateWindowExW(
                0,
                class.as_ptr(),
                w(if super::setup::admin() {
                    "VPN Guard • Администратор"
                } else {
                    "VPN Guard"
                })
                .as_ptr(),
                style | WS_VISIBLE,
                ((GetSystemMetrics(0) - width) / 2).max(0),
                ((GetSystemMetrics(1) - height) / 2).max(0),
                width,
                height,
                0,
                0,
                instance,
                null(),
            ) == 0
        {
            MessageBoxW(
                0,
                w("Не удалось создать окно.").as_ptr(),
                class.as_ptr(),
                MB_ICONERROR,
            );
            return;
        }
        let mut msg = zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
#[test]
fn dashboard_never_infers_vpn_access_from_filters() {
    assert!(overview(true, Some(true), false, true).contains("Ждём ответа службы"));
    assert!(overview(true, Some(true), true, true).contains("Предпросмотр"));
    assert!(overview(false, Some(true), false, false).contains("ответа"));
    assert!(overview(true, Some(true), false, false).contains("одного пути"));
    assert!(overview(true, Some(false), false, false).contains("отсутствуют"));
    assert!(overview(true, None, false, false).contains("не проверены"));
    assert!(overview(true, Some(true), true, false).contains("Предпросмотр"));
    for state in [Some(true), None] {
        let line = overview(true, state, false, false);
        assert!(line.contains("«Служба»"));
        assert!(!line.contains("выбранного EXE"));
    }
    for line in [
        overview(false, Some(true), false, false),
        overview(true, Some(true), false, true),
        overview(true, Some(true), true, false),
        overview(true, Some(false), false, false),
    ] {
        assert!(!line.contains("Действует запрет"));
    }
}

#[test]
fn filter_history_cannot_override_live_status() {
    for event in [LOCK_NOTICE, BLOCK_NOTICE, REMOVE_NOTICE] {
        assert_eq!(header_notice(event), "Операция WFP записана в журнал");
    }
    assert_eq!(header_notice("Ошибка записи"), "Ошибка записи");
}

#[test]
fn block_recovery_requires_confirmed_absence() {
    assert!(block_hint(None).contains("может разорвать"));
    assert!(block_hint(Some(true)).contains("Снять запрет"));
    assert!(block_hint(Some(false)).contains("новое соединение"));
    for state in [Some(true), None] {
        assert!(!block_hint(state).contains("новое соединение"));
    }
    assert!(RECONNECT.contains("новое соединение"));
    assert!(RECONNECT.contains("общий запрет"));
    assert!(RECONNECT.contains("Диагностика"));
}

#[test]
fn lost_service_invalidates_the_lock_and_status() {
    let s = Status {
        revision: 1,
        count: 1,
        writable: true,
        recoverable: false,
    };
    let (intent, block) = checked_status(Ok(s), Some(Err(Error::Unavailable)));
    assert_eq!(intent, Err(Error::Unavailable));
    assert_eq!(block, None);
    for old in [Some(false), Some(true)] {
        assert_eq!(checked_status(Err(Error::Unavailable), old.map(Ok)).1, None);
    }
    assert_eq!(
        checked_status(Ok(s), Some(Err(Error::Inventory))),
        (Ok(s), None)
    );
    assert_eq!(checked_status(Ok(s), Some(Ok(false))), (Ok(s), Some(false)));
    assert!(review_error(Error::Access, false).contains("администратора"));
    assert!(review_error(Error::Conflict, false).contains("Обновить"));
    assert!(review_error(Error::Unavailable, false).contains("Проверить установку"));
    assert!(!review_error(Error::Unavailable, true).contains("установку"));
}

#[test]
fn route_hints_never_grant_access() {
    use guard_runtime::network::Pair::*;
    assert!(route_hint(Split, 3, 3, false, 1).contains("один"));
    assert!(route_hint(Replaced, 3, 3, false, 1).contains("заново"));
    assert!(route_hint(Missing, 0, 0, false, 8).contains("IPv6"));
    for (dns, routes, alternate) in [(0, 0, false), (3, 0, false), (3, 3, true)] {
        assert!(route_hint(Same, dns, routes, alternate, 1).contains("DNS"));
    }
    assert!(route_hint(Same, 3, 3, false, 0).contains("v2rayN"));
    let hint = route_hint(Same, 3, 3, false, 1);
    assert!(hint.contains("не подтверждает"));
    assert!(hint.contains("Нет свежих данных о причине"));
    assert!(!hint.contains("процесс") && !hint.contains("EXE"));
}

#[cfg(test)]
#[path = "overview_tests.rs"]
mod overview_tests;
