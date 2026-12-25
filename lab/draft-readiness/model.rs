// SPDX-License-Identifier: GPL-3.0-only
#[test]
fn draft_readiness() {
    let path = std::env::var_os("VG_XRAY_FIXTURE").unwrap();
    let mut held = held::Held::open(std::path::Path::new(&path)).unwrap();
    let (image, signature) = held.sample().unwrap();
    assert!(signature == Signature::Absent);
    assert_eq!(
        image
            .sha256
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        std::env::var("VG_TEST_DIGEST").unwrap()
    );
    // Model context only. No live process, no driver, no administrative decision.
    let (mut s, mut a) = fixture();
    s.scope.image = image;
    s.signature = signature;
    s.live = None;
    s.driver = None;
    a.scope = s.scope.clone();
    for d in [Decision::None, Decision::Draft(&a)] {
        assert!(matches!(Review::begin(&s, d), Err(Stop::NoDecision)));
    }
    println!("Held: Absent. Review: NoDecision.");
}
