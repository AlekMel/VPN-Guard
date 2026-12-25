// SPDX-License-Identifier: GPL-3.0-only
//! The live footer expires independently of the read-only, historical detail page.
use super::*;
use guard_runtime::{GateNote, GateReason};

#[derive(Default)]
pub(super) struct View {
    pub(super) requested: bool,
    worker: Option<pending::Pending<Option<GateNote>>>,
    visible: Option<GateNote>,
    expired: bool,
    pub(super) details: Option<Details>,
}

pub(super) enum Details {
    Waiting,
    Missing,
    Expired,
    Past(GateReason, String),
}

fn label(reason: GateReason) -> &'static str {
    match reason {
        GateReason::MultipleApplications => "Найдено несколько подходящих процессов приложения.",
        GateReason::ApplicationUnverified => "Не удалось проверить процесс приложения.",
        GateReason::IndependentEvidenceMissing => "Не хватило данных для проверки VPN-туннеля.",
        GateReason::ResolverMismatch => "Не удалось подтвердить совпадение DNS с профилем.",
        GateReason::NoManagedDns => "У профиля нет подтверждённой привязки к DNS службы.",
        GateReason::MissingTcpObservation => "Не хватило данных для проверки TCP.",
    }
}

impl View {
    pub(super) fn start(&mut self, status: Result<Status, Error>, store: Option<&Store>) {
        if !std::mem::take(&mut self.requested) {
            return;
        }
        let Ok(s) = status else { return };
        if !s.writable || bridge::target() != Ok(None) || !super::super::setup::admin() {
            return;
        }
        let Some([rule]) = store.map(|s| s.data.rules.as_slice()) else {
            return;
        };
        if rule.hold || rule.mode != Mode::Vpn {
            return;
        }
        let rule = rule.clone();
        self.worker = pending::spawn(move || tcp::gate_note(s.revision, &rule));
    }
    pub(super) fn text(&self) -> Option<&'static str> {
        if self.expired {
            return Some(
                "Ответ устарел. Чтобы узнать причину заново, нажмите «Проверить причину».",
            );
        }
        self.visible.as_ref()?.reason().map(label)
    }
    pub(super) fn finish_start(&mut self) {
        if self.details.is_some() && self.worker.is_none() {
            self.details = Some(Details::Missing);
        }
    }
    pub(super) fn poll(&mut self) -> bool {
        if let Some(result) = pending::poll(&mut self.worker, std::time::Instant::now()) {
            let note = result.ok().flatten();
            if self.details.is_some() {
                self.details = Some(match note {
                    Some(n) => match n.reason() {
                        Some(reason) => Details::Past(reason, time()),
                        None => Details::Expired,
                    },
                    None => Details::Missing,
                });
            } else {
                self.visible = note;
            }
            return true;
        }
        if self.visible.is_some() && self.text().is_none() {
            self.visible = None;
            self.expired = true;
            return true;
        }
        false
    }
}

#[test]
fn no_file_diagnosis_from_an_unverified_process() {
    let app = label(GateReason::ApplicationUnverified);
    assert!(app.contains("процесс") && !app.contains("файл"));
    assert!(label(GateReason::MultipleApplications).contains("несколько подходящих процессов"));
    assert!(label(GateReason::IndependentEvidenceMissing).contains("проверки VPN-туннеля"));
    assert_eq!(View::default().text(), None);
}

impl App {
    fn missing_reason(&self) -> (&'static str, &'static str, &'static str) {
        if bridge::target() != Ok(None) {
            return (
                "Предпросмотр не показывает причину",
                "Эта проверка доступна только в основном окне.",
                "Откройте VPN Guard без предпросмотра и выберите «Диагностика».",
            );
        }
        let admin = super::super::setup::admin();
        if self.intent == Err(Error::Unavailable) {
            return (
                "Нет ответа службы",
                if admin {
                    "Проверка причины требует связи со службой."
                } else {
                    "Для проверки нужны служба и права администратора."
                },
                "Откройте «Служба» → «Проверить установку». Это не меняет настройки.",
            );
        }
        if !admin {
            return (
                "Нужны права администратора",
                "Проверка доступна владельцу правил с этими правами.",
                "В разделе «Служба» выберите «Открыть от администратора».",
            );
        }
        if self.intent.is_err() || self.intent.is_ok_and(|s| !s.writable) {
            return (
                "Проверка недоступна",
                "Не удалось подтвердить доступ к проверке причины.",
                "В разделе «Служба» проверьте состояние службы и доступ к правилам.",
            );
        }
        (
            "Нет свежего ответа о причине",
            "Причину для текущего профиля подтвердить не удалось.",
            "В «Приложения» сверьте правило «Только VPN» с профилем VPN.",
        )
    }

    pub(super) fn draw_gate_details(&mut self, c: &Canvas) {
        let Some(details) = &self.gate.details else {
            return;
        };
        c.label(275, 136, 652, -26, INK, "Проверка доступа через VPN");
        let mut next = "Для новой проверки вернитесь и нажмите «Проверить причину».";
        let (heading, reason, line) = match details {
            Details::Past(cause, received) => (
                format!("Прошлая проверка   ·   Ответ получен в {received}"),
                "VPN Guard не разрешил доступ через VPN",
                label(*cause),
            ),
            Details::Waiting => (
                "Проверка началась".into(),
                "Проверяем причину…",
                "Ждём результат проверки.",
            ),
            Details::Missing => {
                let (title, info, step) = self.missing_reason();
                next = step;
                ("Результат недоступен".into(), title, info)
            }
            Details::Expired => (
                "Результат недоступен".into(),
                "Ответ устарел",
                "Срок ответа истёк до завершения проверки.",
            ),
        };
        c.label(275, 181, 640, 18, MUTED, &heading);
        c.panel(274, 231, 660, 131, 18, 0xffefd7);
        c.label(299, 252, 606, -23, 0x733908, reason);
        c.label(299, 301, 606, 19, 0x6a4621, line);
        c.label(275, 393, 651, -18, INK, "Текущая защита не подтверждена.");
        c.label(275, 427, 651, 17, MUTED, next);
        self.button(c, 51, (275, 500), 234, "Назад к диагностике", true);
        c.label(528, 509, 120, 15, MUTED, "Esc");
    }
}
