// SPDX-License-Identifier: GPL-3.0-only
#[cfg(windows)]
pub mod bridge;
#[cfg(windows)]
mod probe;
#[cfg(windows)]
mod setup;
#[cfg(windows)]
mod store;
#[cfg(windows)]
mod ui;
#[cfg(windows)]
pub use probe::policy;
#[cfg(windows)]
pub use ui::run;
#[cfg(windows)]
fn timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
#[cfg(windows)]
pub fn report() -> String {
    diagnose(bridge::target().unwrap_or(Some(0))).0
}
#[cfg(windows)]
pub fn diagnose(pid: Option<u32>) -> (String, u8) {
    let result = guard_runtime::request(pid, &guard_runtime::Request::Status);
    let network = result
        .and_then(|s| guard_runtime::network_status(pid, s.revision))
        .map_or_else(|_| "null".to_string(), |n| n.json());
    let (status, code) = match result {
        Ok(s) => (
            format!(
                r#"{{"revision":{},"rules":{},"writable":{},"recoverable":{},"applied":false}}"#,
                s.revision, s.count, s.writable, s.recoverable
            ),
            6,
        ),
        Err(e) => (
            format!(r#"{{"error":{},"applied":null}}"#, e as u8),
            if pid.is_none() && e == guard_runtime::Error::Unavailable {
                6
            } else {
                e as u8
            },
        ),
    };
    let preview = pid.is_some();
    let p = probe::Probe::read();
    // Only fixed status labels and counts. No aliases, paths, SIDs or IPs.
    let (service, driver, vpn) = (p.service, p.driver, p.vpn);
    let up = p.wifi.iter().filter(|a| a.1).count();
    let now = timestamp();
    let inventory = guard_runtime::inventory::Inventory::read().json();
    (
        format!(
            r#"{{"schema_version":1,"state":"unverified","policy_revision":null,"network_generation":null,"vpn_ready":null,"protection_verified":false,"profiles":[],"reasons":["NO_ENFORCEMENT_EVIDENCE"],"measured_at":{now},"preview":{preview},"intent":{status},"network":{network},"observations":{{"service":"{service}","driver":"{driver}","v2rayN":"{vpn}","wifi_up":{up},{inventory}}}}}"#
        ),
        code,
    )
}
#[cfg(windows)]
#[test]
fn no_service_never_reports_protection() {
    assert!(report().contains("\"protection_verified\":false"));
    assert!(report().contains("\"vpn_ready\":null"));
}
