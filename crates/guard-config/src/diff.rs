// SPDX-License-Identifier: GPL-3.0-only
use super::{Draft, Row, Value};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq)]
pub struct Change {
    pub id: String,
    pub old: Option<String>,
    pub new: Option<String>,
    pub dns_changed: bool,
    pub revoke: bool,
    pub restart: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Preview {
    pub apps: Vec<Change>,
    pub expected_revision: u64,
    pub transport_changed: bool,
    pub link_changed: bool,
    pub missing: Vec<String>,
}
fn action(row: Option<&Row>) -> Option<String> {
    match row?.get("action")? {
        Value::Text(a) => Some(a.clone()),
        _ => None,
    }
}

pub fn diff(old: &Draft, new: &Draft) -> Preview {
    let transport_changed = old.vpn != new.vpn || old.endpoints != new.endpoints;
    let link_changed = old.links != new.links;
    let ids = old
        .apps
        .keys()
        .chain(new.apps.keys())
        .collect::<BTreeSet<_>>();
    let apps = ids
        .into_iter()
        .map(|id| {
            let a = old.apps.get(id);
            let b = new.apps.get(id);
            let dns_changed =
                a.and_then(|r| r.get("dns_profile")) != b.and_then(|r| r.get("dns_profile"));
            // P1 uses a global barrier, including when interfaces or V change.
            let changed = a != b || transport_changed || link_changed;
            Change {
                id: id.clone(),
                old: action(a),
                new: action(b),
                dns_changed,
                revoke: changed,
                restart: changed,
            }
        })
        .collect();
    let mut missing = new.missing.clone();
    missing.push("policy".into());
    Preview {
        apps,
        expected_revision: old.revision,
        transport_changed,
        link_changed,
        missing,
    }
}
