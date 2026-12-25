// SPDX-License-Identifier: GPL-3.0-only
#![cfg_attr(windows, windows_subsystem = "windows")]
#[cfg(windows)]
fn main() {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|s| s == "--block-only")
    {
        if guard_runtime::run().is_err() {
            std::process::exit(1)
        }
    } else {
        guard_ui::run()
    }
}
#[cfg(not(windows))]
fn main() {
    eprintln!("VPN Guard requires Windows 11 x64.")
}
