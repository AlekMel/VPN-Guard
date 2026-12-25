// SPDX-License-Identifier: GPL-3.0-only
use super::*;

#[test]
fn full_partial_recovered() {
    let full = "4 запрета WFP подтверждены\nДрайвер • имя найдено\nIPv4 • TUN";
    for (wifi, wfp, driver, seen, partial) in [
        (Wifi::Unset, Some(true), Driver::Named, true, false),
        (Wifi::Unknown, None, Driver::Unknown, false, true),
        (Wifi::Unset, Some(true), Driver::Named, true, false),
    ] {
        let view = Evidence {
            wifi,
            wfp,
            driver,
            seen,
            image: true,
        };
        let text = view.details(|| {
            assert!(!partial);
            full.to_owned()
        });
        let lock = view.block().unwrap();
        if partial {
            for message in [&text, &lock] {
                for required in [
                    "Частичная проверка",
                    "только файл EXE",
                    "нет подтверждения WFP",
                    "драйвер",
                    "Защита не подтверждена",
                    "Обновить",
                    "Допуск через TUN закрыт",
                ] {
                    assert!(message.contains(required), "{message}");
                }
                for stale in [
                    "4 запрета WFP подтверждены",
                    "имя найдено",
                    "IPv4 • TUN",
                    "расходятся",
                    "отсутствуют",
                    "TCP-соединения",
                ] {
                    assert!(!message.contains(stale));
                }
            }
        } else {
            assert_eq!(text, full);
            assert!(lock.contains("четыре запрета"));
            assert!(!lock.contains("Частичная"));
        }
    }
}

#[test]
fn missing_is_not_disagreement_or_a_file_match() {
    let mut view = Evidence {
        wifi: Wifi::Unknown,
        wfp: None,
        driver: Driver::Unknown,
        seen: false,
        image: false,
    };
    let text = view.details(|| panic!());
    assert!(text.contains("EXE не подтверждён"));
    assert!(!text.contains("только файл EXE"));
    assert!(text.contains("Приложения"));
    assert!(view.block().unwrap().contains("EXE не подтверждён"));
    view.wfp = Some(false);
    assert!(view.block().unwrap_err().contains("расходятся"));
    view.wfp = Some(true);
    assert!(view.block().unwrap().contains("по пути"));
    view.wfp = None;
    view.wifi = Wifi::Unset;
    assert!(!view.block().unwrap_err().contains("расходятся"));
    assert!(view.details(|| "детали".into()).starts_with("детали"));
}

#[test]
#[ignore = "Two real modal windows with synthetic evidence, requires a desktop"]
fn partial_dialogs() {
    let view = Evidence {
        wifi: Wifi::Unknown,
        wfp: None,
        driver: Driver::Unknown,
        seen: false,
        image: true,
    };
    for text in [view.details(|| unreachable!()), view.block().unwrap()] {
        super::super::dialog(0, &text, false);
    }
}
