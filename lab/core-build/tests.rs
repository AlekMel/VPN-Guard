// SPDX-License-Identifier: GPL-3.0-only
use super::*;

#[test]
fn matches_the_five_previously_audited_members() {
    // SHA-256 of sorted UTF-8 URL|member|size|sha256 lines (LF, no final LF)
    // projected independently from vg-release-audit.jsonl on 2026-12-25.
    let mut lines = vec![];
    for b in CATALOG {
        for url in b.sources {
            lines.push(format!("{}|{}|{}|{}", url, b.member, b.size, b.sha256));
        }
    }
    lines.sort();
    assert_eq!(lines.len(), 5);
    assert_eq!(
        hex(&guard_driver_api::sha256(lines.join("\n").as_bytes())),
        "1977eaf1b399f260dd6ebd8b68ddece826eaa212d826a5153e3e9c3ba4c4af2f"
    );
}

#[test]
fn requires_size_and_every_digest_byte() {
    for b in CATALOG {
        assert_eq!(identify(b.size, b.sha256, CATALOG), Some(b));
        assert_eq!(identify(b.size + 1, b.sha256, CATALOG), None);
        let mut bad = b.sha256.as_bytes().to_vec();
        bad[63] = if bad[63] == b'0' { b'1' } else { b'0' };
        assert_eq!(
            identify(b.size, std::str::from_utf8(&bad).unwrap(), CATALOG),
            None
        );
    }
}

#[test]
fn provenance_is_specific_to_the_component() {
    assert_eq!(CATALOG[0].version, Some(Version::ReleaseTag("26.12.22")));
    assert_eq!(CATALOG[1].version, None);
    assert_eq!(CATALOG[1].sources.len(), 2);
    assert_eq!(CATALOG[2].version, Some(Version::GoModule("1.14.3")));
    assert_eq!(CATALOG[2].role, Role::CreatorCandidate);
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::{
        fs::{self, File, OpenOptions},
        io::{Seek, SeekFrom, Write},
        path::PathBuf,
    };

    struct Fixture(PathBuf);
    impl Fixture {
        fn new(tag: &str) -> Self {
            let path = std::env::current_exe()
                .unwrap()
                .with_file_name(format!("{}-{tag}.exe", std::process::id()));
            File::create_new(&path).unwrap().write_all(b"abc").unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    static TEST_BUILD: &[Build] = &[Build {
        size: 3,
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        name: "fixture",
        role: Role::CreatorCandidate,
        member: "fixture.exe",
        version: None,
        sources: &[],
    }];

    #[test]
    fn original_cursor_untouched_and_no_filename_match() {
        let f = Fixture::new("xray");
        let mut file = File::open(&f.0).unwrap();
        file.seek(SeekFrom::Start(2)).unwrap();
        assert_eq!(inspect(&f.0, &file).unwrap(), Finding::Unknown);
        assert!(matches!(
            windows::read(&f.0, &file, TEST_BUILD),
            Ok(Finding::Known(_))
        ));
        assert_eq!(file.stream_position().unwrap(), 2);
        fs::write(&f.0, b"abd").unwrap();
        assert_eq!(
            windows::read(&f.0, &file, TEST_BUILD).unwrap(),
            Finding::Unknown
        );
    }

    #[test]
    fn same_name_after_replacement_is_not_the_selection() {
        let f = Fixture::new("selected");
        let g = Fixture::new("replacement");
        let old = File::open(&f.0).unwrap();
        fs::rename(&g.0, &f.0).unwrap();
        assert!(inspect(&f.0, &old).is_err());
        assert_eq!(
            inspect(&f.0, &File::open(&f.0).unwrap()).unwrap(),
            Finding::Unknown
        );
    }

    #[test]
    fn competing_writer_is_not_unknown_build() {
        let f = Fixture::new("busy");
        let read = File::open(&f.0).unwrap();
        let writer = OpenOptions::new().write(true).open(&f.0).unwrap();
        assert!(matches!(inspect(&f.0, &read), Err(Error::Read(_))));
        drop(writer);
        assert!(inspect(&f.0, &read).is_ok());
    }

    #[test]
    fn held_selection_denies_write_and_delete() {
        let f = Fixture::new("held");
        let read = File::open(&f.0).unwrap();
        let held = windows::lock(&read).unwrap();
        assert!(OpenOptions::new().write(true).open(&f.0).is_err());
        assert!(fs::remove_file(&f.0).is_err());
        drop(held);
        assert!(OpenOptions::new().write(true).open(&f.0).is_ok());
    }

    #[test]
    fn wrong_selection_and_unsupported_paths() {
        let f = Fixture::new("first");
        let g = Fixture::new("second");
        let file = File::open(&f.0).unwrap();
        assert!(matches!(inspect(&g.0, &file), Err(Error::Changed)));
        for p in [
            r"relative.exe",
            r"\\invalid\never\file.exe",
            r"C:\file:stream.exe",
            r"C:\file.dll",
        ] {
            assert!(matches!(
                inspect(std::path::Path::new(p), &file),
                Err(Error::Unsupported)
            ));
        }
    }
}
