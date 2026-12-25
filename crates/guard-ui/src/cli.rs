// SPDX-License-Identifier: GPL-3.0-only
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    let args: Vec<_> = std::env::args().skip(1).collect();
    let split = if args.first().is_some_and(|a| a == "--console") {
        2.min(args.len())
    } else {
        0
    };
    let (prefix, args) = args.split_at(split);
    let Ok(pid) = guard_ui::bridge::endpoint(prefix) else {
        return ExitCode::from(2);
    };
    match args {
        [cmd] if cmd == "preview" && pid.is_none() => match guard_ui::bridge::preview() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(7)
            }
        },
        [cmd] if cmd == "doctor" || cmd == "status" => {
            let (json, code) = guard_ui::diagnose(pid);
            println!("{json}");
            ExitCode::from(code)
        }
        [cmd, file] if cmd == "validate" => {
            let (message, code) = guard_ui::policy(file);
            println!("{message}");
            ExitCode::from(code)
        }
        [cmd, rev, path]
            if cmd == "vpn-review" || (cfg!(feature = "lab-wfp") && cmd == "lab-driver-reset") =>
        {
            let Ok(r) = rev.parse() else {
                return ExitCode::from(2);
            };
            let action = if cfg!(feature = "lab-wfp") && cmd == "lab-driver-reset" {
                guard_runtime::driver_reset
            } else {
                guard_runtime::vpn_review
            };
            match action(pid, r, path) {
                Ok(snapshot) => {
                    println!("{}", snapshot.json());
                    ExitCode::from(6)
                }
                Err(e) => {
                    eprintln!("{}", e.text());
                    ExitCode::from(e as u8)
                }
            }
        }
        [cmd, rev, path]
            if cmd.starts_with("block-")
                || (cfg!(feature = "lab-wfp") && cmd.starts_with("lab-block-"))
                || cmd.starts_with("vpn-lock-") =>
        {
            let Ok(r) = rev.parse() else {
                return ExitCode::from(2);
            };
            match guard_ui::bridge::block(pid, cmd, r, path) {
                Ok(_) => {
                    let state = if cmd.ends_with("-check") || cmd.ends_with("-install") {
                        "обнаружены"
                    } else {
                        "отсутствуют"
                    };
                    println!("Фильтры запрета для пути EXE {state}. Защита VPN не подтверждена.");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{}", e.text());
                    ExitCode::from(e as u8)
                }
            }
        }
        [cmd, rev] => {
            let Ok(r) = rev.parse() else {
                return ExitCode::from(2);
            };
            match guard_ui::bridge::command(pid, cmd, r) {
                Ok(_) if cfg!(feature = "lab-wfp") && cmd.starts_with("lab-deny-") => {
                    let state = if matches!(cmd.as_str(), "lab-deny-install" | "lab-deny-check") {
                        "обнаружены"
                    } else {
                        "отсутствуют"
                    };
                    println!(
                        "Объекты лабораторного запрета WFP {state}. Фильтрация трафика не проверена."
                    );
                    ExitCode::SUCCESS
                }
                Ok(s) => {
                    println!(
                        "Редакция {}. Правил {}. К сети не применено.",
                        s.revision, s.count
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{}", e.text());
                    ExitCode::from(e as u8)
                }
            }
        }
        [cmd] if cmd == "--help" => {
            println!(
                "guard-cli preview\nguard-cli [--console PID] status | doctor | vpn-review <редакция> <путь EXE> | validate <путь TOML> | save/revoke/restore/apply <редакция>\nguard-cli block-<install|check|remove|empty> <редакция> <путь EXE>\nguard-cli vpn-lock-<install|check|remove|empty> <редакция> <путь EXE>"
            );
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("guard-cli --help");
            ExitCode::from(2)
        }
    }
}
#[cfg(not(windows))]
fn main() {
    std::process::exit(5)
}
