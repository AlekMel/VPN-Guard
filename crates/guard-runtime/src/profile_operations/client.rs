// SPDX-License-Identifier: GPL-3.0-only
use super::{Failure, Id, Operation, Outcome, Receipt, Result, Target, VERSION};

// The authenticated transport must bind the live Action and ticket to this
// submission. Recovery deliberately takes no submit callback or Action.
fn checked(op: Operation, response: Result<Receipt>) -> Result<Outcome> {
    let r = response?;
    if r.operation != op {
        return Err(Failure::Conflict);
    }
    Ok(r.outcome)
}

pub fn submit(
    version: u8,
    reviewed: Target,
    random_id: impl FnOnce() -> Result<Id>,
    persist_new: impl FnOnce(&[u8; 101]) -> Result<()>,
    send_once: impl FnOnce(Operation) -> Result<Receipt>,
) -> Result<Outcome> {
    if version != VERSION {
        return Err(Failure::Unsupported);
    }
    let op = Operation {
        id: random_id()?,
        target: reviewed,
    }
    .validate()?;
    persist_new(&op.encode())?;
    checked(op, send_once(op))
}

pub fn recover(
    version: u8,
    saved: &[u8],
    current_owner: super::Digest,
    query_only: impl FnOnce(Operation) -> Result<Receipt>,
) -> Result<Outcome> {
    if version != VERSION {
        return Err(Failure::Unsupported);
    }
    let op = Operation::decode(saved)?;
    if op.target.owner != current_owner {
        return Err(Failure::Access);
    }
    checked(op, query_only(op))
}

#[cfg(windows)]
pub fn system_id() -> Result<Id> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut id = [0; 16];
    // SAFETY: user mode. Synchronous system RNG writes only the live stack array.
    let rc = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            id.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if rc != 0 || id == [0; 16] {
        return Err(Failure::Unknown);
    }
    Ok(id)
}

// One unresolved handle per private profile directory. Never overwrite an
// earlier handle. The integrator retires it only after explicit reconciliation.
pub fn remember(path: &std::path::Path, bytes: &[u8; 101]) -> Result<()> {
    use std::io::Write;
    Operation::decode(bytes)?;
    let mut f = std::fs::File::create_new(path).map_err(|_| Failure::Storage)?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| Failure::Storage)
}
