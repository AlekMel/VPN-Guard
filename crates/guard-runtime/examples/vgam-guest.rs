// SPDX-License-Identifier: GPL-3.0-only
fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    match guard_runtime::guest() {
        Ok(()) => return std::process::ExitCode::SUCCESS,
        Err(e) => eprintln!("VGAM STOP {e:?}. No retry. NO_GRANT"),
    }
    std::process::ExitCode::FAILURE
}
