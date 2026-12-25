// SPDX-License-Identifier: GPL-3.0-only
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [revision, path, id] = args.as_slice() else {
        return ExitCode::from(2);
    };
    let Ok(revision) = revision.parse() else {
        return ExitCode::from(2);
    };
    match guard_runtime::lab_reset_id(revision, path, id) {
        Ok(_) => {
            println!("REVIEW run={id} NO_GRANT");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Unconfirmed: {}", e.text());
            ExitCode::FAILURE
        }
    }
}
#[cfg(not(windows))]
fn main() {
    std::process::exit(2)
}
