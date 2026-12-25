// SPDX-License-Identifier: GPL-3.0-only
// Appended only to the staged cfg(test) copy of the kernel sender.
#[test]
fn sender_to_window_without_etw() {
    use super::{EVENT_DESCRIPTOR, Error, PROVIDER, Report, Window};
    let provider = Provider::new();
    provider.install(0, 9);
    let nonce = 0x8102_0304_0506_0708;
    for (ids, expected) in [
        (&[1][..], None),
        (&[3], Some("no_stamp")),
        (&[4], Some("mapping_unconfirmed")),
        (&[3, 4], None),
        (&[1, 3], None),
        (&[4, 1], None),
        (&[], None),
    ] {
        let mut window = Window::default();
        window.put(0, nonce, 10);
        window.put(3, nonce, 50);
        let mut time = 10;
        let mut write = |handle, e: &Event, bytes: &[u8; 8]| {
            assert_eq!(handle, 9);
            let d = EVENT_DESCRIPTOR {
                Id: e.id,
                Version: e.version,
                Channel: e.channel,
                Level: e.level,
                Opcode: e.opcode,
                Task: e.task,
                Keyword: e.keyword,
            };
            time += 5;
            window.event(&PROVIDER, &d, time, bytes);
            true
        };
        for &id in ids {
            if id == 1 {
                provider.emit(nonce, nonce, &mut write);
            } else {
                provider.reject(id, nonce, &mut write);
            }
        }
        let mut report = Report::default();
        let outcome = report.decide(Ok(()), false, window, Some([0; 3]));
        assert_eq!(report.reason, expected);
        if ids == [1] {
            assert_eq!(outcome, Ok(nonce));
        } else {
            assert_eq!(outcome, Err(Error::Unverified));
        }
    }
    provider.drain(|h| assert_eq!(h, 9));
}
