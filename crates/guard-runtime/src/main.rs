// SPDX-License-Identifier: GPL-3.0-only
#[cfg(windows)]
fn main() {
    if let Err(e) = guard_runtime::run() {
        eprintln!("{}", e.text());
        std::process::exit(e as i32)
    }
}
#[cfg(not(windows))]
fn main() {
    std::process::exit(5)
}
