// SPDX-License-Identifier: GPL-3.0-only
//! Two distinct, short-lived, offline fixtures. No sockets or file access.
fn main() {
    println!("{} READY (idle only)", if cfg!(carrier) { "B" } else { "A" });
    std::thread::sleep(std::time::Duration::from_secs(240));
}
