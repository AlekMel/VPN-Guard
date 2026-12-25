// SPDX-License-Identifier: GPL-3.0-only
//! Symbolic deny-only candidate set. No GUIDs, handles, API bindings or installation.
#![no_std]
#![forbid(unsafe_code)]

mod scheduler;
pub use scheduler::{OBJECT_CAP, Scheduler, Set};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    Boot,
    Persistent,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    Connect,
    Accept,
    Packet,
    Forward,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object {
    Provider,
    Sublayer,
    Deny(Family, Lifetime, Layer),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    CheckPrerequisites,
    Begin,
    Add(Object),
    Commit,
    Inspect,
    VerifyContinuity,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    KeepClosed,
    AbortAndInspect,
    InspectUnderBarrier,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    pub at: Action,
    pub recovery: Recovery,
}
#[derive(Debug, PartialEq, Eq)]
pub struct ReviewRequired;

fn objects() -> impl Iterator<Item = Object> {
    [Object::Provider, Object::Sublayer].into_iter().chain(
        [Lifetime::Boot, Lifetime::Persistent]
            .into_iter()
            .flat_map(|life| {
                [Family::V4, Family::V6]
                    .into_iter()
                    .flat_map(move |family| {
                        [Layer::Connect, Layer::Accept, Layer::Packet, Layer::Forward]
                            .into_iter()
                            .map(move |layer| Object::Deny(family, life, layer))
                    })
            }),
    )
}

/// Compare only our isolated namespace. Unknown or duplicate objects block review.
pub fn matches_inventory(ours: &[Object]) -> bool {
    ours.len() == objects().count() && objects().all(|obj| ours.contains(&obj))
}

pub fn plan() -> impl Iterator<Item = Action> {
    [Action::CheckPrerequisites, Action::Begin]
        .into_iter()
        .chain(objects().map(Action::Add))
        .chain([Action::Commit, Action::Inspect, Action::VerifyContinuity])
}

/// Pure failure injection. A lost commit response calls for inventory, never blind deletion.
pub fn simulate(mut acknowledge: impl FnMut(Action) -> bool) -> Result<ReviewRequired, Failure> {
    for at in plan() {
        if !acknowledge(at) {
            let recovery = match at {
                Action::CheckPrerequisites | Action::Begin => Recovery::KeepClosed,
                Action::Add(_) => Recovery::AbortAndInspect,
                _ => Recovery::InspectUnderBarrier,
            };
            return Err(Failure { at, recovery });
        }
    }
    Ok(ReviewRequired)
}
pub mod transaction;
