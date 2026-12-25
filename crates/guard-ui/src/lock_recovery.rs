// SPDX-License-Identifier: GPL-3.0-only
//! Recovery uses the service inventory, never the active editor.
use super::*;
use guard_runtime::InstalledLock;

pub(super) fn explain(e: Error) -> &'static str {
    match e {
        Error::Unavailable => {
            "Связь прервана. Состояние запрета неизвестно. Проверьте установку, затем «Обновить» и «Проверить». Не повторяйте снятие вслепую."
        }
        Error::Conflict => {
            "Редакция или запрет изменились. Нажмите «Обновить» и сверьте путь заново."
        }
        Error::Invalid | Error::Unsupported => {
            "Служба не поддерживает проверку запрета. Откройте совместимый комплект. Не удаляйте службу вручную."
        }
        Error::Inventory | Error::Unverified => {
            "Состав WFP не подтверждён. Возможны чужие или неполные фильтры. Не удаляйте их вручную. Проверьте службу и редакцию."
        }
        Error::Access => {
            "Нужны владелец журнала и права администратора. Откройте «Служба» от имени владельца."
        }
        _ => e.text(),
    }
}

pub(super) fn inspect(s: Status) -> Result<Option<InstalledLock>, Error> {
    if !s.writable || bridge::target() != Ok(None) {
        return Err(Error::Access);
    }
    let lock = guard_runtime::installed_lock(s.revision)?;
    if lock.is_some() && s.count != 1 {
        return Err(Error::Conflict);
    }
    Ok(lock)
}
pub(super) fn label(lock: &InstalledLock) -> &'static str {
    if lock.vpn {
        "Только VPN"
    } else {
        "Запрет"
    }
}

fn recover(
    s: Status,
    mut inventory: impl FnMut() -> Result<Option<InstalledLock>, Error>,
    confirm: impl FnOnce(&str) -> bool,
    remove: impl FnOnce(Request) -> Result<Status, Error>,
) -> Result<Option<&'static str>, Error> {
    if !s.writable {
        return Err(Error::Access);
    }
    let Some(active) = inventory()? else {
        return Ok(Some(RECONNECT));
    };
    if s.count != 1 || !guard_runtime::block_path(&active.path) {
        return Err(Error::Conflict);
    }
    let text = format!(
        "Снять четыре запрета для всех пользователей?\n\n{}\nРежим «{}» · редакция {}\n\nПуть получен из WFP и сверен с журналом службы. Выбор в редакторе не используется. Если файл удалён, запрет для этого пути всё равно действует. Другие ограничения сохранятся.",
        active.path,
        label(&active),
        s.revision
    );
    if !confirm(&text) {
        return Ok(None);
    }
    if inventory()?.as_ref() != Some(&active) {
        return Err(Error::Conflict);
    }
    let req = lock_request((&active.path, active.vpn), s.revision, Barrier::Remove);
    if remove(req)? != s || inventory()?.is_some() {
        return Err(Error::Inventory);
    }
    Ok(Some(RECONNECT))
}

pub(super) fn show(h: HWND, s: Status, remove: bool) -> Result<(), &'static str> {
    let inventory = || ipc(move || inspect(s));
    if remove {
        let outcome = recover(
            s,
            inventory,
            |msg| dialog(h, msg, true),
            |q| ipc(move || request(None, &q)),
        )
        .map_err(explain)?;
        if let Some(msg) = outcome {
            dialog(h, msg, false);
        }
    } else {
        let Some(active) = inventory().map_err(explain)? else {
            dialog(h, RECONNECT, false);
            return Ok(());
        };
        let path = active.path.clone();
        let vpn = active.vpn;
        let details = if vpn {
            let report = ipc(move || guard_runtime::vpn_review(None, s.revision, &path));
            review_display::block_reply(report).unwrap_or_else(|_| {
                "Проверка EXE или TUN недоступна. Допуск VPN не подтверждён.".to_string()
            })
        } else {
            "Проверка подписи и текущего файла для снятия не требуется.".to_string()
        };
        if inventory().map_err(explain)?.as_ref() != Some(&active) {
            return Err(explain(Error::Conflict));
        }
        dialog(
            h,
            &format!(
                "WFP подтвердил четыре запрета по пути\n{}\nРежим «{}» · редакция {}\n\n{details}\n\nДля отмены нажмите «Снять запрет». Восстанавливать удалённый EXE не нужно.",
                active.path,
                label(&active),
                s.revision
            ),
            false,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn status() -> Status {
        Status {
            revision: 8,
            count: 1,
            writable: true,
            recoverable: false,
        }
    }
    fn fixture(vpn: bool) -> InstalledLock {
        InstalledLock {
            vpn,
            path: r"c:\program files\fixture\deleted.exe".into(),
        }
    }
    #[test]
    fn deleted_exe_and_other_selection_cannot_choose_the_remove_target() {
        for vpn in [true, false] {
            let active = fixture(vpn);
            let mut replies = [Some(active.clone()), Some(active.clone()), None].into_iter();
            let result = recover(
                status(),
                || Ok(replies.next().unwrap()),
                |prompt| prompt.contains(&active.path),
                |q| {
                    assert_eq!(q, lock_request((&active.path, vpn), 8, Barrier::Remove));
                    Ok(status())
                },
            );
            assert_eq!(result, Ok(Some(RECONNECT)));
            assert_eq!(replies.len(), 0);
            assert_eq!(
                recover(
                    status(),
                    || Ok(Some(active.clone())),
                    |_| false,
                    |_| panic!()
                ),
                Ok(None)
            );
        }
    }
    #[test]
    fn loss_or_change_never_reports_reconnection() {
        let active = Ok(Some(fixture(true)));
        for second in [Ok(None), Ok(Some(fixture(false))), Err(Error::Unavailable)] {
            let mut list = [active.clone(), second].into_iter();
            assert!(recover(status(), || list.next().unwrap(), |_| true, |_| panic!()).is_err());
        }
        let mut list = [active.clone(), active, Err(Error::Unavailable)].into_iter();
        assert_eq!(
            recover(
                status(),
                || list.next().unwrap(),
                |_| true,
                |_| Ok(status())
            ),
            Err(Error::Unavailable)
        );
        assert!(explain(Error::Unavailable).contains("неизвестно"));
        assert!(
            recover(
                Status {
                    writable: false,
                    ..status()
                },
                || panic!(),
                |_| panic!(),
                |_| panic!()
            )
            .is_err()
        );
    }
}
