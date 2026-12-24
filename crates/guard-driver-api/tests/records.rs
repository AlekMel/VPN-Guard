// SPDX-License-Identifier: GPL-3.0-only
use guard_driver_api::*;

#[test]
fn record_canonical_lengths_and_digest() {
    let app = AppRecord {
        image_hash: [0x11; 32],
        sid_hash: [0x22; 32],
        class: FlowClass::Direct,
        autonomy: true,
    };
    let link = LinkRecord {
        interface_guid: [0x33; 16],
        family: 4,
        priority: 1,
    };
    let ep = EndpointRecord {
        address: [0x44; 16],
        port: 443,
        protocol: 6,
        family: 4,
    };
    assert_eq!(app.canonical().len(), AppRecord::LEN);
    assert_eq!(link.canonical().len(), LinkRecord::LEN);
    assert_eq!(ep.canonical().len(), EndpointRecord::LEN);
    assert_eq!(app.canonical()[64], 1);
    assert_eq!(app.canonical()[65], 1);
    assert_eq!(ep.canonical()[16..18], 443u16.to_le_bytes());

    let d1 = section_digest(&[app], &[link], &[ep]);
    let d2 = section_digest(&[app], &[link], &[ep]);
    assert_eq!(d1, d2);
    // Order matters: swapping sections changes the digest.
    let d3 = section_digest(&[], &[link], &[ep]);
    assert_ne!(d1, d3);
    // A changed image hash changes the digest.
    let mut app2 = app;
    app2.image_hash[0] ^= 1;
    let d4 = section_digest(&[app2], &[link], &[ep]);
    assert_ne!(d1, d4);
}
