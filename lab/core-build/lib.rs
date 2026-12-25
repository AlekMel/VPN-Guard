// SPDX-License-Identifier: GPL-3.0-only
//! Static diagnostic for a local file already selected and opened by the caller.
//! No certificate decision, process attribution, enrollment or network action.
//!
//! ```no_run
//! # #[cfg(windows)]
//! fn show(path: &std::path::Path, selected: &std::fs::File) {
//!     use vg_core_build::{inspect, Finding};
//!     match inspect(path, selected) {
//!         Ok(Finding::Known(b)) => println!("{} {:?} {:?} {:?}", b.name, b.role, b.version, b.sources),
//!         Ok(Finding::Unknown) => println!("Unknown build"),
//!         Err(e) => eprintln!("Inspection unavailable: {e:?}"),
//!     }
//! }
//! ```
#![cfg(windows)]
#[cfg(test)]
mod tests;
mod windows;
pub use windows::inspect;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    CarrierOrCreatorCandidate,
    CreatorCandidate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Version {
    ReleaseTag(&'static str),
    GoModule(&'static str),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Build {
    pub name: &'static str,
    pub role: Role,
    pub version: Option<Version>,
    pub size: u64,
    pub sha256: &'static str,
    pub member: &'static str,
    /// All audited packages containing these bytes, not a claim about their origin.
    pub sources: &'static [&'static str],
}

#[derive(Debug, Eq, PartialEq)]
pub enum Finding {
    Known(&'static Build),
    Unknown,
}

#[derive(Debug)]
pub enum Error {
    Read(std::io::Error),
    Changed,
    Unsupported,
    TooLarge,
    Allocation,
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Read(e)
    }
}

const BUNDLES: &[&str] = &[
    "https://github.com/2dust/v2rayN/releases/download/7.25.6/v2rayN-windows-64.zip",
    "https://github.com/2dust/v2rayN/releases/download/7.25.6/v2rayN-windows-64-desktop.zip",
];

static CATALOG: &[Build] = &[
    Build {
        name: "Xray",
        role: Role::CarrierOrCreatorCandidate,
        version: Some(Version::ReleaseTag("26.12.22")),
        size: 36195328,
        sha256: "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb",
        member: "xray.exe",
        sources: &[
            "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip",
        ],
    },
    Build {
        name: "Xray",
        role: Role::CarrierOrCreatorCandidate,
        version: None,
        size: 38781440,
        sha256: "accbc95197799903338d59796dff54f79e854cea6cfc87be9c9949211f9a96e6",
        member: "v2rayN-windows-64/bin/xray/xray.exe",
        sources: BUNDLES,
    },
    Build {
        name: "sing-box",
        role: Role::CreatorCandidate,
        version: Some(Version::GoModule("1.14.3")),
        size: 81987584,
        sha256: "5c19bb3f8c12d4e85b3d47fe63123a7624b314b58dd7a8e32f51004f1c4d2faf",
        member: "v2rayN-windows-64/bin/sing_box/sing-box.exe",
        sources: BUNDLES,
    },
];

fn hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for b in digest {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

fn identify(size: u64, hex: &str, entries: &'static [Build]) -> Option<&'static Build> {
    entries.iter().find(|e| e.size == size && e.sha256 == hex)
}
