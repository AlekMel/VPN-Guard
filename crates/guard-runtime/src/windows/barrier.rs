// SPDX-License-Identifier: GPL-3.0-only
//! Isolated, persistent laboratory barrier. Never creates a permit.
use super::*;
use guard_wfp::transaction::{Backend, COUNT, Failure, change_if};
use windows_sys::{
    Win32::{NetworkManagement::WindowsFilteringPlatform::*, System::Rpc::RPC_C_AUTHN_WINNT},
    core::GUID,
};

const ROOT: u128 = 0xbfe73081_a929_477b_9d37_d018202ac000;
const LAYERS: [GUID; COUNT - 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_OUTBOUND_IPPACKET_V4,
    FWPM_LAYER_OUTBOUND_IPPACKET_V6,
    FWPM_LAYER_IPFORWARD_V4,
    FWPM_LAYER_IPFORWARD_V6,
];
const TAG: &[u8] = b"VpnGuard/lab-deny/v1";
#[derive(Clone, Default)]
enum Scope {
    #[default]
    Global,
    Application(Vec<u8>),
    EmptyApplicationCheck,
    Discovery(std::cell::OnceCell<Vec<u8>>),
}
impl Scope {
    fn global(&self) -> bool {
        matches!(self, Self::Global)
    }
    fn app_id(&self) -> &[u8] {
        match self {
            Self::Application(id) => id,
            _ => &[],
        }
    }
    // Compare every condition in the same read transaction. No editing
    // operation ever receives this discovery-only scope.
    fn accept_id(&self, id: &[u8]) -> bool {
        if id.len() > 2048 || id.len() < 4 || id.len() % 2 != 0 {
            return false;
        }
        match self {
            Self::Discovery(first) => first.get_or_init(|| id.to_vec()).as_slice() == id,
            Self::Application(expected) => expected == id,
            _ => false,
        }
    }
    fn valid_flags(&self, flags: u32) -> bool {
        // BFE may index the ALE_APP_ID equality condition on insertion.
        flags == FWPM_FILTER_FLAG_PERSISTENT
            || (!self.global() && flags == FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_INDEXED)
    }
    fn key(&self, i: usize) -> GUID {
        let offset = if self.global() { 0 } else { 0x100 };
        GUID::from_u128(ROOT + offset + i as u128)
    }
    fn count(&self) -> usize {
        if self.global() { COUNT } else { 6 }
    }
    fn tag(&self) -> &'static [u8] {
        if self.global() {
            TAG
        } else {
            b"VpnGuard/lab-block/v1"
        }
    }
}
fn same(a: GUID, b: GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}
struct Engine(HANDLE, Option<u32>, Scope);
impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: user mode, sole owner. Closing also ends any outstanding transaction.
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}
impl Engine {
    fn open() -> std::result::Result<Self, u32> {
        // SAFETY: user mode, zero fields select local non-dynamic defaults.
        // Session and result storage live through the synchronous RPC.
        unsafe {
            let mut session: FWPM_SESSION0 = zeroed();
            session.txnWaitTimeoutInMSec = 1000;
            let mut h = 0;
            let rc = FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut h);
            if rc == 0 {
                Ok(Self(h, None, Scope::default()))
            } else {
                Err(rc)
            }
        }
    }
    fn query(&mut self, i: usize) -> Option<bool> {
        // SAFETY: user mode, typed API output owns the nested pointers through
        // FwpmFreeMemory0. Read only on success and check lengths and union tags.
        let key = |i| self.2.key(i);
        let tag = self.2.tag();
        unsafe {
            let tagged = |b: FWP_BYTE_BLOB| {
                b.size as usize == tag.len()
                    && !b.data.is_null()
                    && std::slice::from_raw_parts(b.data, tag.len()) == tag
            };
            let ours = |p: *mut GUID| p.as_ref().is_some_and(|v| same(*v, key(0)));
            macro_rules! read {
                ($get:ident,$missing:ident,$v:ident,$check:expr) => {{
                    let mut raw = null_mut();
                    match $get(self.0, &key(i), &mut raw) as i32 {
                        0 => {
                            let $v = raw.as_ref()?;
                            let ok = !matches!(self.2, Scope::EmptyApplicationCheck)
                                && tagged($v.providerData)
                                && ($check);
                            FwpmFreeMemory0(&mut raw.cast::<std::ffi::c_void>());
                            ok.then_some(true)
                        }
                        $missing => Some(false),
                        rc => {
                            self.1 = Some(rc as u32);
                            None
                        }
                    }
                }};
            }
            match i {
                0 => read!(
                    FwpmProviderGetByKey0,
                    FWP_E_PROVIDER_NOT_FOUND,
                    p,
                    same(p.providerKey, key(0))
                        && p.flags == FWPM_PROVIDER_FLAG_PERSISTENT
                        && p.serviceName.is_null()
                ),
                1 => read!(
                    FwpmSubLayerGetByKey0,
                    FWP_E_SUBLAYER_NOT_FOUND,
                    s,
                    same(s.subLayerKey, key(1))
                        && ours(s.providerKey)
                        && s.weight == 0xe930
                        && s.flags == FWPM_SUBLAYER_FLAG_PERSISTENT
                ),
                _ => read!(
                    FwpmFilterGetByKey0,
                    FWP_E_FILTER_NOT_FOUND,
                    f,
                    same(f.filterKey, key(i))
                        && ours(f.providerKey)
                        && same(f.subLayerKey, key(1))
                        && same(f.layerKey, LAYERS[i - 2])
                        && self.2.valid_flags(f.flags)
                        && f.action.r#type == FWP_ACTION_BLOCK
                        && if self.2.global() {
                            f.numFilterConditions == 0
                        } else {
                            f.numFilterConditions == 1
                                && f.filterCondition.as_ref().is_some_and(|c| {
                                    same(c.fieldKey, FWPM_CONDITION_ALE_APP_ID)
                                        && c.matchType == FWP_MATCH_EQUAL
                                        && c.conditionValue.r#type == FWP_BYTE_BLOB_TYPE
                                        && c.conditionValue.Anonymous.byteBlob.as_ref().is_some_and(
                                            |blob| {
                                                blob.size <= 2048
                                                    && !blob.data.is_null()
                                                    && self.2.accept_id(std::slice::from_raw_parts(
                                                        blob.data,
                                                        blob.size as usize,
                                                    ))
                                            },
                                        )
                                })
                        }
                        && f.weight.r#type == FWP_UINT8
                        && f.weight.Anonymous.uint8 == 15
                ),
            }
        }
    }
    fn read_only(&mut self) -> Option<bool> {
        // SAFETY: user mode, exclusive borrow of a live local engine.
        unsafe {
            let rc = FwpmTransactionBegin0(self.0, FWPM_TXN_READ_ONLY);
            if rc != 0 {
                self.1 = Some(rc);
                return None;
            }
        }
        let state = self.inspect();
        if self.abort() { state } else { None }
    }
}
impl Backend for Engine {
    fn object_count(&self) -> usize {
        self.2.count()
    }
    fn begin(&mut self) -> bool {
        // SAFETY: user mode, serialized on the service thread, valid engine.
        unsafe { FwpmTransactionBegin0(self.0, 0) == 0 }
    }
    fn inspect(&mut self) -> Option<bool> {
        let first = self.query(0)?;
        (1..self.object_count())
            .all(|i| self.query(i) == Some(first))
            .then_some(first)
    }
    fn edit(&mut self, i: usize, add: bool) -> bool {
        let key = |i| self.2.key(i);
        let tag = self.2.tag();
        let kind = if self.2.global() { "deny" } else { "block" };
        let mut name = wide(&format!("VPN Guard LAB {kind} v1 / {i}"));
        let mut provider = key(0);
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: null_mut(),
        };
        let tag = FWP_BYTE_BLOB {
            size: tag.len() as u32,
            data: tag.as_ptr().cast_mut(),
        };
        // SAFETY: user mode. All referenced buffers remain live for each synchronous
        // call. Zeroed optional pointers are null. No keys come from IPC.
        unsafe {
            if !add {
                return match i {
                    0 => FwpmProviderDeleteByKey0(self.0, &key(i)),
                    1 => FwpmSubLayerDeleteByKey0(self.0, &key(i)),
                    _ => FwpmFilterDeleteByKey0(self.0, &key(i)),
                } == 0;
            }
            match i {
                0 => {
                    let mut p: FWPM_PROVIDER0 = zeroed();
                    p.providerKey = provider;
                    p.displayData = display;
                    p.providerData = tag;
                    p.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
                    FwpmProviderAdd0(self.0, &p, null_mut()) == 0
                }
                1 => {
                    let mut s: FWPM_SUBLAYER0 = zeroed();
                    s.subLayerKey = key(i);
                    s.providerKey = &mut provider;
                    s.displayData = display;
                    s.providerData = tag;
                    s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
                    s.weight = 0xe930;
                    FwpmSubLayerAdd0(self.0, &s, null_mut()) == 0
                }
                _ => {
                    let mut f: FWPM_FILTER0 = zeroed();
                    f.filterKey = key(i);
                    f.providerKey = &mut provider;
                    f.displayData = display;
                    f.providerData = tag;
                    f.subLayerKey = key(1);
                    f.layerKey = LAYERS[i - 2];
                    f.flags = FWPM_FILTER_FLAG_PERSISTENT;
                    f.weight.r#type = FWP_UINT8;
                    f.weight.Anonymous.uint8 = 15;
                    f.action.r#type = FWP_ACTION_BLOCK;
                    let mut condition: FWPM_FILTER_CONDITION0 = zeroed();
                    let mut blob = FWP_BYTE_BLOB {
                        size: self.2.app_id().len() as u32,
                        data: self.2.app_id().as_ptr().cast_mut(),
                    };
                    if !self.2.global() {
                        condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                        condition.matchType = FWP_MATCH_EQUAL;
                        condition.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                        condition.conditionValue.Anonymous.byteBlob = &mut blob;
                        f.numFilterConditions = 1;
                        f.filterCondition = &mut condition;
                    }
                    FwpmFilterAdd0(self.0, &f, null_mut(), null_mut()) == 0
                }
            }
        }
    }
    fn abort(&mut self) -> bool {
        // SAFETY: user mode, live handle for this transaction only.
        unsafe { FwpmTransactionAbort0(self.0) == 0 }
    }
    fn commit(&mut self) -> bool {
        // SAFETY: user mode, live handle for this transaction only.
        unsafe { FwpmTransactionCommit0(self.0) == 0 }
    }
    fn reopen_and_read(&mut self) -> Option<bool> {
        let mut fresh = Self::open().ok()?;
        fresh.2 = self.2.clone();
        std::mem::swap(self, &mut fresh);
        drop(fresh);
        self.read_only()
    }
}
pub(crate) fn observe() -> (Option<bool>, Option<u32>) {
    match Engine::open() {
        Ok(mut engine) => (engine.read_only(), engine.1),
        Err(rc) => (None, Some(rc)),
    }
}
pub(super) fn execute(action: Barrier) -> Result<()> {
    execute_scope(action, Scope::default())
}
fn execute_scope(action: Barrier, scope: Scope) -> Result<()> {
    if matches!(scope, Scope::EmptyApplicationCheck) && action != Barrier::CheckEmpty {
        return Err(Error::Invalid);
    }
    let mut engine = Engine::open().map_err(|_| Error::Inventory)?;
    engine.2 = scope;
    apply(&mut engine, action, || Ok(()))
}
trait Inventory: Backend {
    fn scope(&mut self) -> &mut Scope;
    fn snapshot(&mut self) -> Option<bool>;
}
impl Inventory for Engine {
    fn scope(&mut self) -> &mut Scope {
        &mut self.2
    }
    fn snapshot(&mut self) -> Option<bool> {
        self.read_only()
    }
}
fn apply(
    engine: &mut impl Inventory,
    action: Barrier,
    guard: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if matches!(engine.scope(), Scope::Discovery(_)) {
        return Err(Error::Invalid);
    }
    match action {
        Barrier::Check | Barrier::CheckEmpty => {
            if engine.snapshot() == Some(action == Barrier::Check) {
                Ok(())
            } else {
                Err(Error::Inventory)
            }
        }
        Barrier::Install | Barrier::Remove => {
            let mut denied = None;
            change_if(engine, action == Barrier::Install, || {
                denied = guard().err();
                denied.is_none()
            })
            .map_err(|e| match e {
                Failure::RolledBack => denied.unwrap_or(Error::Rollback),
                Failure::Uncertain => Error::Inventory,
            })
        }
    }
}
// Only the service derives the native path, never a caller-provided WFP blob.
// Removal intentionally does not open the EXE, which might have been deleted.
fn native_id(path: &str) -> Result<Vec<u8>> {
    if !block_path(path) {
        return Err(Error::Invalid);
    }
    Ok(id_for(&volume_root()?, path))
}
fn volume_root() -> Result<String> {
    let mut device = [0u16; 512];
    // SAFETY: user mode. Local system drive only, borrowed UTF-16 buffers.
    let len = unsafe {
        QueryDosDeviceW(
            wide("C:").as_ptr(),
            device.as_mut_ptr(),
            device.len() as u32,
        )
    };
    if len == 0 {
        return Err(Error::Unverified);
    }
    let end = device
        .iter()
        .position(|v| *v == 0)
        .ok_or(Error::Unverified)?;
    let root = String::from_utf16(&device[..end])
        .map_err(|_| Error::Unverified)?
        .to_ascii_lowercase();
    let volume = root
        .strip_prefix(r"\device\harddiskvolume")
        .ok_or(Error::Unverified)?;
    if volume.is_empty() || !volume.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::Unverified);
    }
    Ok(root)
}
fn id_for(root: &str, path: &str) -> Vec<u8> {
    wide(&(root.to_owned() + &path[2..].to_ascii_lowercase()))
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect()
}
pub(super) struct HeldImage {
    pub file: std::fs::File,
    _parents: Vec<std::fs::File>,
}
enum Expected<'a> {
    Journal(&'a Rule),
    Plan(guard_policy::flow::ImageKey<'a>),
}
pub(super) fn profile_image(image: guard_policy::flow::ImageKey<'_>) -> Result<HeldImage> {
    let id = native_id(image.path)?;
    verify_image(image.path, Expected::Plan(image), &id)
}
fn verify_image(path: &str, expected: Expected<'_>, id: &[u8]) -> Result<HeldImage> {
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    let mut current = std::path::PathBuf::from(r"C:\");
    let mut parents = vec![];
    let mut parts = path[3..].split('\\').peekable();
    while let Some(part) = parts.next() {
        current.push(part);
        if parts.peek().is_none() {
            break;
        }
        // Retain every parent without delete sharing to exclude rename races.
        let dir = std::fs::File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&current)
            .map_err(|_| Error::Unverified)?;
        let meta = dir.metadata().map_err(|_| Error::Unverified)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::Unverified);
        }
        parents.push(dir);
    }
    let file = std::fs::File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| Error::Unverified)?;
    let meta = file.metadata().map_err(|_| Error::Unverified)?;
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.len() > 134217728
    {
        return Err(Error::Unverified);
    }
    // SAFETY: user mode. File stays open and immutable through both Win32 calls.
    // The WFP blob is borrowed for a bounded comparison and freed exactly once.
    unsafe {
        let mut info = zeroed();
        if GetFileInformationByHandle(file.as_raw_handle() as isize, &mut info) == 0 {
            return Err(Error::Unverified);
        }
        let identity = (u128::from(info.dwVolumeSerialNumber) << 64)
            | (u128::from(info.nFileIndexHigh) << 32)
            | u128::from(info.nFileIndexLow);
        match expected {
            Expected::Journal(r) if identity == r.file => {}
            Expected::Plan(image) if instance::matches_file_id(&file, image) => {}
            _ => return Err(Error::Unverified),
        }
        let mut blob = null_mut();
        if FwpmGetAppIdFromFileName0(wide(path).as_ptr(), &mut blob) != 0 || blob.is_null() {
            return Err(Error::Unverified);
        }
        let b = &*blob;
        let ok = b.size as usize == id.len()
            && !b.data.is_null()
            && std::slice::from_raw_parts(b.data, id.len()) == id;
        FwpmFreeMemory0(&mut blob.cast::<std::ffi::c_void>());
        if !ok {
            return Err(Error::Unverified);
        }
    }
    let hash = match expected {
        Expected::Journal(r) => r.image,
        Expected::Plan(image) => image.sha256,
    };
    if digest(&file, meta.len())? != hash {
        return Err(Error::Unverified);
    }
    if let Expected::Plan(image) = expected {
        if !identity::publisher_matches(&file, path, image.publisher) {
            return Err(Error::Unverified);
        }
    }
    Ok(HeldImage {
        file,
        _parents: parents,
    })
}
fn digest(file: &std::fs::File, len: u64) -> Result<[u8; 32]> {
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(134217729)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Unverified)?;
    if bytes.len() as u64 != len || !bytes.starts_with(b"MZ") {
        return Err(Error::Unverified);
    }
    Ok(sha256(&bytes))
}
#[test]
fn exe_hash_requires_the_complete_held_file() {
    let path = std::env::current_exe().unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let expected = sha256(&bytes);
    assert_eq!(digest(&file, bytes.len() as u64).unwrap(), expected);
    assert!(digest(&std::fs::File::open(&path).unwrap(), bytes.len() as u64 + 1).is_err());
    let mut changed = bytes;
    changed[2] ^= 1;
    assert_ne!(sha256(&changed), expected);
}
/// Read-only identity and inventory checks. Never open BFE from preview.
pub(super) fn review(
    path: &str,
    p: &Policy,
    machine: bool,
) -> Result<(Option<HeldImage>, Option<bool>)> {
    let r = p.lock_rule(path, true)?;
    let id = native_id(path)?;
    let held = verify_image(path, Expected::Journal(r), &id);
    let state = if machine {
        Engine::open().ok().and_then(|mut engine| {
            engine.2 = Scope::Application(id);
            engine.read_only()
        })
    } else {
        None
    };
    Ok((held.ok(), state))
}
pub(super) fn authorize(j: &Journal, q: &Request, who: [u8; 32], allowed: bool) -> Result<()> {
    if !allowed || who == [0; 32] || (j.revision != 0 && j.owner != who) {
        return Err(Error::Access);
    }
    if q.parts().1 != j.revision {
        return Err(Error::Conflict);
    }
    Ok(())
}
pub(super) trait Retired {
    fn retired(&self) -> Result<u64>;
    fn retire(&self, revision: u64) -> Result<()>;
}

pub(super) fn application_request(
    req: &Request,
    j: &Journal,
    fence: &impl Retired,
    check: impl Fn() -> Result<()>,
) -> Result<Vec<u8>> {
    let mut engine = Engine::open().map_err(|_| Error::Inventory)?;
    application(
        &mut engine,
        req,
        j,
        &volume_root()?,
        fence,
        check,
        |path, r, id| verify_image(path, Expected::Journal(r), id),
    )
}
fn application<H>(
    engine: &mut impl Inventory,
    req: &Request,
    j: &Journal,
    root: &str,
    fence: &impl Retired,
    check: impl Fn() -> Result<()>,
    verify: impl FnOnce(&str, &Rule, &[u8]) -> Result<H>,
) -> Result<Vec<u8>> {
    if let Request::LockState(rev) = req {
        let mut b = b"VGLK1".to_vec();
        b.extend(rev.to_le_bytes());
        *engine.scope() = Scope::Discovery(Default::default());
        if !engine.snapshot().ok_or(Error::Inventory)? {
            b.push(0);
            return Ok(b);
        }
        let Scope::Discovery(first) = engine.scope() else {
            return Err(Error::Inventory);
        };
        let id = first.get().ok_or(Error::Inventory)?;
        let units: Vec<_> = id
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        let native = String::from_utf16(&units).map_err(|_| Error::Inventory)?;
        let tail = native
            .strip_suffix('\0')
            .and_then(|s| s.strip_prefix(root))
            .filter(|s| s.starts_with('\\'))
            .ok_or(Error::Inventory)?;
        let path = format!("c:{tail}");
        let vpn = matches!(j.current.rules.as_slice(),[r] if r.mode==1);
        let rule = j
            .current
            .lock_rule(&path, vpn)
            .map_err(|_| Error::Inventory)?;
        if *rev == 0 || id_for(root, &path) != *id {
            return Err(Error::Inventory);
        }
        b.push(rule.mode);
        b.extend(path.as_bytes());
        return Ok(b);
    }
    let (action, path, vpn) = match req {
        Request::Block(_, op, path) => (op, path, false),
        Request::VpnLock(_, op, path) => (op, path, true),
        _ => return Err(Error::Invalid),
    };
    let rule = j.current.lock_rule(path, vpn)?;
    let id = id_for(root, path);
    let _hold = if *action == Barrier::Install {
        Some(verify(path, rule, &id)?)
    } else {
        None
    };
    *engine.scope() = Scope::Application(id);
    // A prior Remove must never target a replacement at the same path.
    // The single dispatcher serializes journal writes and BFE operations.
    if matches!(action, Barrier::Install | Barrier::Remove) {
        check()?;
    }
    apply(engine, action.clone(), || {
        check()?;
        match action {
            Barrier::Install if fence.retired()? >= j.revision => return Err(Error::Conflict),
            // Persist first. If commit fails, removal is still permitted and
            // the next fresh installation requires Save even after restart.
            Barrier::Remove => fence.retire(j.revision)?,
            _ => {}
        }
        check()
    })?;
    Ok(Vec::new())
}

#[cfg(test)]
#[path = "barrier_recovery_tests.rs"]
mod recovery_tests;

pub(super) fn require_no_block() -> Result<()> {
    // All six keys must be absent. A nonmatching condition or tag is a conflict.
    execute_scope(Barrier::CheckEmpty, Scope::EmptyApplicationCheck)
}
#[test]
fn bfe_indexing_never_masks_disabled_or_foreign_flags() {
    let app = Scope::Application(vec![1, 0]);
    let indexed = FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_INDEXED;
    assert!(app.valid_flags(indexed));
    assert!(app.valid_flags(FWPM_FILTER_FLAG_PERSISTENT));
    assert!(!Scope::default().valid_flags(indexed));
    assert!(!app.valid_flags(FWPM_FILTER_FLAG_INDEXED));
    assert!(!app.valid_flags(indexed | FWPM_FILTER_FLAG_DISABLED));
    assert!(!app.valid_flags(indexed | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT));
}
