// SPDX-License-Identifier: GPL-3.0-only
//! Diagnostic model. Inputs represent trusted observations, never a request format.
mod policy;
pub use policy::*;
#[cfg(windows)]
pub mod held;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Xray,
    SingBox,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Creator,
    Carrier,
    CreatorAndCarrier,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Signature {
    Absent,
    Invalid,
    Signed,
    Unknown,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Image {
    pub path: String,
    pub volume: u64,
    pub id: u128,
    pub changed: u64,
    pub length: u64,
    pub sha256: [u8; 32],
}
#[derive(Clone, PartialEq, Eq)]
pub struct Scope {
    pub image: Image,
    pub engine: Engine,
    pub version: String,
    pub role: Role,
    pub user: [u8; 32],
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub birth: u64,
    pub boot: [u8; 16],
    pub session: u32,
    pub user: [u8; 32],
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub process: Process,
    pub volume: u64,
    pub id: u128,
    pub service: u64,
    pub generation: u64,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Approval {
    pub scope: Scope,
    pub admin: [u8; 32],
    pub revision: u64,
    pub until: u64,
    pub instance: Binding,
}
#[derive(Clone, Copy)]
pub enum Decision<'a> {
    None,
    Draft(&'a Approval),
    Administrator(&'a Approval),
    Revoked,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub scope: Scope,
    pub signature: Signature,
    pub live: Option<Process>,
    pub driver: Option<Binding>,
    pub revision: u64,
    pub now: u64,
}
