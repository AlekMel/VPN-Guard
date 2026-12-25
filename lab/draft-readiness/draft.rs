// SPDX-License-Identifier: GPL-3.0-only
// In the temporary test module only, supply form values and run work inline.
thread_local! {
    static PIN: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}
fn fields(_: HWND) -> Result<Fields> {
    let mut v = Fields::default();
    v[1] = std::env::var("VG_XRAY_FIXTURE").unwrap();
    v[4] = PIN.with_borrow(Clone::clone);
    Ok(v)
}

fn exchange<T>(
    _: HWND,
    writing: bool,
    work: impl FnOnce() -> std::result::Result<T, Error>,
) -> Result<T> {
    assert!(!writing);
    work().map_err(|_| "worker failed")
}

#[test]
fn draft_readiness() {
    let v = fields(0).unwrap();
    assert!(needed(&v));
    let first = inspect(0, &v, &None).unwrap();
    assert!(!first.changed);
    let digest = std::env::var("VG_TEST_DIGEST").unwrap();
    assert_eq!(&first.marks[1][32..], digest);
    write(&v, &first.marks, &None).unwrap();
    drop(first);
    let saved = read().unwrap();
    let (restored, marks) = saved.as_ref().unwrap();
    assert_eq!(restored, &v);
    assert!(restored[4].is_empty());
    let review = inspect(0, restored, &saved).unwrap();
    assert!(!review.changed);
    assert!(review.details.contains("встроенная подпись отсутствует"));
    assert!(review.details.contains(LABELS[4]));
    assert!(review.details.contains("Xray 26.12.22 (тег выпуска)"));
    let mut stale = marks.clone();
    stale[1] = "0".repeat(96);
    let mismatch = inspect(0, restored, &Some((restored.clone(), stale))).unwrap();
    assert!(mismatch.changed && !mismatch.details.contains("26.12.22"));
    assert!(parse(restored, [1; 32]).is_err());
    ACTIVE.set(true);
    for id in [203, 204, 221] {
        assert!(
            super::run(0, id)
                .unwrap_err()
                .contains("Неполный локальный черновик")
        );
    }

    let path = &restored[1];
    let held = guard_runtime::discovery::select_exe(path).unwrap();
    let result = vg_core_build::inspect(path.as_ref(), &held.file);
    let Ok(vg_core_build::Finding::Known(build)) = &result else {
        panic!("catalog mismatch")
    };
    assert_eq!(build.name, "Xray");
    assert_eq!(build.sha256, digest);
    assert_eq!(
        build.version,
        Some(vg_core_build::Version::ReleaseTag("26.12.22"))
    );
    let embedded = search::certificate(&held.file);
    assert_eq!(embedded, Some(false));
    assert!(!held.signed);
    let (message, selectable) = search::summary(result, held.signed, embedded);
    assert!(selectable && message.contains("отсутствует"));
    println!("{message}");
    assert!(
        certificates::signed(&held.file, path, 1)
            .unwrap_err()
            .contains("Хеш EXE не подходит")
    );
    // A valid checksum on a draft is not proof of a certificate.
    let mut forged = restored.clone();
    forged[4] = digest.clone();
    let decoded = decode(&encode(&forged, marks).unwrap()).unwrap().0;
    PIN.with_borrow_mut(|pin| *pin = decoded[4].clone());
    let warning = inspect(0, &decoded, &saved).unwrap();
    assert!(
        warning
            .details
            .contains("хеш EXE не заменяет SHA-256 сертификата")
    );
    PIN.with_borrow_mut(String::clear);
    let sha256 = hash(&decoded[4]).unwrap();
    let invalid = Image {
        path: path.clone(),
        volume: 1,
        file: 1,
        sha256,
        publisher: sha256,
    };
    assert!(
        certificates::validate(1, &invalid)
            .unwrap_err()
            .contains("Хеш EXE не подходит")
    );
    assert_eq!(read().unwrap(), saved);
    assert_eq!(fs::read_dir(directory().unwrap()).unwrap().count(), 1);
    println!("Local draft only. Missing transport certificate. No submission.");
}
