// SPDX-License-Identifier: GPL-3.0-only
#[test]
fn draft_readiness() {
    let path = std::env::var("VG_XRAY_FIXTURE").unwrap();
    let selected = super::discovery::select_exe(&path).unwrap();
    assert!(!selected.signed);
    let mut bytes = Vec::new();
    let mut file = &selected.file;
    std::io::Seek::rewind(&mut file).unwrap();
    let mut input = std::io::Read::take(file, 36_195_329);
    std::io::Read::read_to_end(&mut input, &mut bytes).unwrap();
    assert_eq!(bytes.len(), 36_195_328);
    let digest = guard_driver_api::sha256(&bytes);
    assert_eq!(
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        std::env::var("VG_TEST_DIGEST").unwrap()
    );
    assert!(same_path(&selected.file, &path));
    assert!(!publisher_matches(&selected.file, &path, digest));
    println!("Runtime: publisher_matches(file, path, sha256(file)) = false.");
}
