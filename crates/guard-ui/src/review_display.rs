// SPDX-License-Identifier: GPL-3.0-only
use guard_runtime::network::{Driver, Review, Wifi};

#[derive(Clone, Copy)]
pub(super) struct Evidence {
    wifi: Wifi,
    wfp: Option<bool>,
    driver: Driver,
    seen: bool,
    image: bool,
}

impl From<Review> for Evidence {
    fn from(r: Review) -> Self {
        Self {
            wifi: r.network.wifi,
            wfp: r.wfp_block,
            driver: r.driver,
            seen: r.process_seen,
            image: r.image_matches,
        }
    }
}
impl Evidence {
    fn partial(self) -> Option<String> {
        // Network::decode enforces Wifi::Unknown iff Event::Unavailable.
        // A missing WFP result alone is normal in preview. Keep any independent
        // process, driver or WFP observations in the standard detailed report.
        if self.wifi != Wifi::Unknown
            || self.wfp.is_some()
            || self.driver != Driver::Unknown
            || self.seen
        {
            return None;
        }
        let file = if self.image {
            "Подтверждён только файл EXE. Совпали путь, ID и SHA-256."
        } else {
            "Файл EXE не подтверждён."
        };
        Some(format!(
            "Частичная проверка. Допуск через TUN закрыт.\n\n{file}\nНет надёжных данных о сети, процессе и драйвере. Защита не подтверждена.\nПо этому пути нет подтверждения WFP. Прежний запрет мог сохраниться.\n\nНажмите «Обновить» и повторите проверку."
        ))
    }

    pub(super) fn details(self, describe: impl FnOnce() -> String) -> String {
        let mut text = self.partial().unwrap_or_else(describe);
        if !self.image {
            text.push_str("\n\nСверьте путь и отпечаток в «Приложения». Не изменяйте черновик до снятия запрета.");
        }
        text
    }

    // Only called after a first positive WFP read.
    pub(super) fn block(self) -> Result<String, &'static str> {
        match self.wfp {
            None => self.partial().ok_or(
                "Повторная проверка WFP не дала ответа. Прежний запрет мог сохраниться. Нажмите «Обновить».",
            ),
            Some(false) => Err("Результаты WFP расходятся. Обновите состояние."),
            Some(true) if self.image => Ok(
                "Путь и отпечаток EXE подтверждены. WFP подтвердил четыре запрета. Допуска через VPN нет.".into(),
            ),
            Some(true) => Ok(
                "WFP подтвердил четыре запрета по пути. Отпечаток EXE не подтверждён. Допуска через VPN нет.".into(),
            ),
        }
    }
}

pub(super) fn block_reply(
    reply: Result<Review, guard_runtime::Error>,
) -> Result<String, &'static str> {
    let report = reply.map_err(|_| "Не удалось повторно проверить EXE и WFP. Состояние запрета неизвестно. Прежние фильтры могли остаться. Нажмите «Обновить» и повторите проверку.")?;
    Evidence::from(report).block()
}

#[cfg(test)]
#[path = "review_display_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "review_dialog_tests.rs"]
mod dialog_tests;
