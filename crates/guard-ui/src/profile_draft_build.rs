// SPDX-License-Identifier: GPL-3.0-only
//! Display only. Never return an image identity, a pin or an approval.
use vg_core_build::{Error, Finding, Version};

pub(super) fn hint(path: &str, file: &std::fs::File, digest: &str) -> Result<String, &'static str> {
    describe(vg_core_build::inspect(path.as_ref(), file), digest)
}

fn describe(result: Result<Finding, Error>, digest: &str) -> Result<String, &'static str> {
    const CHANGED: &str = "файл изменился при сверке. Проверьте заново.";
    match result {
        Ok(Finding::Known(build)) if build.sha256 == digest => {
            let suffix = match build.version {
                Some(Version::ReleaseTag(v)) => format!(" {v} (тег выпуска)"),
                Some(Version::GoModule(v)) => format!(" {v} (модуль Go)"),
                None => ", версия неизвестна".into(),
            };
            Ok(format!(
                "{}{} по размеру и SHA-256. Это не проверка издателя.",
                build.name, suffix
            ))
        }
        Ok(Finding::Unknown) => Ok("сборка неизвестна. Совпадений в каталоге нет.".into()),
        Ok(Finding::Known(_)) | Err(Error::Changed) => Err(CHANGED),
        Err(_) => Err("не удалось сверить файл с каталогом. Версия неизвестна."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vg_core_build::{Build, Role};

    static XRAY: Build = Build {
        name: "Xray",
        role: Role::CarrierOrCreatorCandidate,
        version: Some(Version::ReleaseTag("26.12.22")),
        size: 1,
        sha256: "fixture",
        member: "xray.exe",
        sources: &[],
    };
    static BUNDLED: Build = Build {
        version: None,
        ..XRAY
    };
    static SING: Build = Build {
        name: "sing-box",
        role: Role::CreatorCandidate,
        version: Some(Version::GoModule("1.14.3")),
        member: "sing-box.exe",
        ..XRAY
    };

    #[test]
    fn catalog_metadata_only() {
        for (entry, expected) in [
            (&XRAY, "Xray 26.12.22 (тег выпуска)"),
            (&BUNDLED, "Xray, версия неизвестна"),
            (&SING, "sing-box 1.14.3 (модуль Go)"),
        ] {
            assert!(
                describe(Ok(Finding::Known(entry)), "fixture")
                    .unwrap()
                    .contains(expected)
            );
        }
        let unknown = describe(Ok(Finding::Unknown), "fixture").unwrap();
        assert!(unknown.contains("неизвестна") && !unknown.contains("Xray"));
    }

    #[test]
    fn stale_or_failed_read_never_shows_a_build() {
        let changed = describe(Err(Error::Changed), "fixture").unwrap_err();
        assert_eq!(
            describe(Ok(Finding::Known(&XRAY)), "other").unwrap_err(),
            changed
        );
        let failed = describe(
            Err(Error::Read(std::io::ErrorKind::PermissionDenied.into())),
            "fixture",
        )
        .unwrap_err();
        assert_ne!(changed, failed);
        for s in [changed, failed] {
            assert!(!s.contains("Xray"));
        }
    }

    #[test]
    fn filename_is_not_evidence() {
        let path = std::env::current_exe().unwrap();
        let held = std::fs::File::open(&path).unwrap();
        let other = path.with_file_name("xray.exe");
        assert!(hint(other.to_str().unwrap(), &held, "fixture").is_err());
        assert!(
            hint(path.to_str().unwrap(), &held, "fixture")
                .unwrap()
                .contains("неизвестна")
        );
    }
}
