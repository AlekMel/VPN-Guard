// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use windows_sys::Win32::{Foundation::ERROR_FILE_NOT_FOUND, System::Registry::*};

const NAME: &str = "GuardDnsPolicyV1";
struct Machine<'a>(&'a storage::Store, HKEY, &'a Journal);
impl Storage for Machine<'_> {
    fn load(&self) -> Result<Option<Row>> {
        let mut buf = [0u8; 128];
        let mut len = buf.len() as u32;
        // SAFETY: user mode. Borrowed service key, live terminated name and bounded
        // output buffer survive this synchronous call. Larger values fail closed.
        let rc = unsafe {
            RegGetValueW(
                self.1,
                null(),
                wide(NAME).as_ptr(),
                RRF_RT_REG_BINARY,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        match rc {
            ERROR_FILE_NOT_FOUND => Ok(None),
            0 => Row::decode(&buf[..len as usize])
                .map(Some)
                .map_err(|_| Error::Storage),
            _ => Err(Error::Storage),
        }
    }
    fn save(&mut self, old: Option<Row>, next: Row) -> Result<()> {
        let bytes = next.encode()?;
        if self.0.load()? != *self.2 || self.load()? != old || STOP.load(Ordering::Acquire) {
            return Err(Error::Conflict);
        }
        // SAFETY: synchronous user-mode writes through the existing machine key.
        // The serialized service owns the key and both input buffers throughout.
        unsafe {
            if RegSetValueExW(
                self.1,
                wide(NAME).as_ptr(),
                0,
                REG_BINARY,
                bytes.as_ptr(),
                bytes.len() as u32,
            ) != 0
                || RegFlushKey(self.1) != 0
            {
                return Err(Error::Storage);
            }
        }
        Ok(())
    }
}
use crate::approval::Record;
pub(in crate::windows::enrollment) fn stored(
    store: &storage::Store,
    j: &Journal,
    r: Record,
    salt: Option<Digest>,
) -> Result<()> {
    let Some(stamp) = r.dns_binding else {
        return Ok(());
    };
    let storage::Store::Machine(key) = store else {
        return Err(Error::Access);
    };
    let row = Machine(store, *key, j).load()?.ok_or(Error::Unverified)?;
    if stamp != row.stamp(j, salt)? {
        return Err(Error::Conflict);
    }
    Ok(())
}

pub(in crate::windows::enrollment) fn save_tcp(
    store: &storage::Store,
    j: &Journal,
    old: Record,
    next: Record,
    salt: Option<Digest>,
) -> Result<()> {
    if next.phase == Phase::Revoked {
        return store.save_decision(old, next, j);
    }
    stored(store, j, next, salt)?;
    store.save_decision(old, next, j)?;
    stored(store, j, next, salt)
}

impl super::super::Session {
    pub(in crate::windows::enrollment) fn policy_exchange(
        &mut self,
        store: &storage::Store,
        who: Digest,
        admin: bool,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let storage::Store::Machine(key) = store else {
            return Err(Error::Access);
        };
        if data.get(PREFIX.len()) == Some(&5) {
            return Err(Error::Unsupported);
        }
        let was_live = self.policy.live.is_some();
        let result = (|| {
            let j = store.load()?;
            let mut m = Machine(store, *key, &j);
            let reply = if matches!(data.get(PREFIX.len()), Some(6..=8)) {
                let r = store.decision()?;
                let salt = self.policy.salt;
                let result =
                    self.tcp_request(&j, r, Caller { id: who, admin }, data, &mut m, |new| {
                        save_tcp(store, &j, r, new, salt)
                    })?;
                if data[PREFIX.len()] != 7 && store.decision()? != r {
                    return Err(Error::Conflict);
                }
                result
            } else {
                self.policy
                    .handle(&j, Caller { id: who, admin }, data, &mut m, || {
                        self.active.invalidate()
                    })?
            };
            if store.load()? != j || STOP.load(Ordering::Acquire) {
                self.policy.invalidate();
                return Err(Error::Conflict);
            }
            Ok(reply)
        })();
        if matches!(result, Err(Error::Storage | Error::Unavailable)) {
            self.policy.invalidate()
        }
        if was_live && self.policy.live.is_none() {
            self.active.invalidate()
        }
        result
    }
}
