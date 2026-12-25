// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::{ffi::c_void, path::PathBuf};
pub(super) const SYSTEM_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const GUARD_SID: &str = "S-1-5-80-1596728090-1478060061-1602426631-1648152201-1458210312";

fn service_sid() -> Option<[u8; 32]> {
    // SAFETY: user mode. Convert the fixed SCM SID into an owned value before LocalFree.
    unsafe {
        let mut raw = null_mut();
        if ConvertStringSidToSidW(wide(GUARD_SID).as_ptr(), &mut raw) == 0 {
            return None;
        }
        let result = if IsValidSid(raw) != 0 && GetLengthSid(raw) == 32 {
            Some(raw.cast::<[u8; 32]>().read())
        } else {
            None
        };
        LocalFree(raw);
        result
    }
}
pub(super) fn service_token() -> bool {
    let Some(sid) = service_sid() else {
        return false;
    };
    // SAFETY: user mode. Check only a duplicate of the process token, not
    // an impersonated pipe client. Aligned SID storage lives through the call.
    unsafe {
        let mut primary = 0;
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut primary,
        ) == 0
        {
            return false;
        }
        let primary = Handle(primary);
        let mut token = 0;
        if user(&primary) != Ok(sha256(&SYSTEM_SID))
            || IsTokenRestricted(primary.0) != 0
            || DuplicateToken(primary.0, SecurityIdentification, &mut token) == 0
        {
            return false;
        }
        let token = Handle(token);
        let mut aligned = [0u32; 8];
        std::ptr::copy_nonoverlapping(sid.as_ptr(), aligned.as_mut_ptr().cast(), sid.len());
        let mut member = 0;
        CheckTokenMembership(token.0, aligned.as_mut_ptr().cast(), &mut member) != 0 && member != 0
    }
}
#[test]
fn interactive_process_cannot_be_service() {
    assert!(!service_token());
    let sid = service_sid().unwrap();
    assert_eq!(&sid[..8], &[1, 6, 0, 0, 0, 0, 0, 5]);
    let ids: Vec<_> = sid[8..]
        .chunks_exact(4)
        .map(|v| u32::from_le_bytes(v.try_into().unwrap()))
        .collect();
    assert_eq!(
        ids,
        [
            80, 1596728090, 1478060061, 1602426631, 1648152201, 1458210312
        ]
    );
}
extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => STOP.store(true, Ordering::Release),
        SERVICE_CONTROL_INTERROGATE => {}
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    }
    0
}
fn status(h: SERVICE_STATUS_HANDLE, state: u32, error: u32) -> Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let s = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: error,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 3000 } else { 0 },
    };
    // SAFETY: user mode. SCM supplied the handle. Status is copied synchronously.
    if unsafe { SetServiceStatus(h, &s) } == 0 {
        return Err(Error::Unavailable);
    }
    Ok(())
}
extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    // SAFETY: user mode. Handler has static lifetime and does not dereference callback data.
    let h = unsafe { RegisterServiceCtrlHandlerExW(wide(SERVICE).as_ptr(), Some(control), null()) };
    if h == 0 {
        return;
    }
    let result = (|| {
        status(h, SERVICE_START_PENDING, 0)?;
        if !service_token() {
            return Err(Error::Access);
        }
        let server = Server {
            pipe: create(None)?,
            store: storage::Store::machine()?,
            preview: None,
            readonly: false,
            mode: AccessMode::from_flag(&std::env::args().nth(1).unwrap_or_default()),
        };
        status(h, SERVICE_RUNNING, 0)?;
        let result = server.serve();
        status(h, SERVICE_STOP_PENDING, 0)?;
        result
    })();
    let _ = status(
        h,
        SERVICE_STOPPED,
        if result.is_ok() { 0 } else { ERROR_GEN_FAILURE },
    );
}
pub fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] | [_]
            if args.is_empty()
                || (cfg!(feature = "lab-wfp") && args[0] == "--lab-wfp")
                || args[0] == "--block-only" =>
        {
            let mut name = wide(SERVICE);
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: name.as_mut_ptr(),
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: null_mut(),
                    lpServiceProc: None,
                },
            ];
            // SAFETY: user mode. Table and service name remain alive until dispatcher returns.
            if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
                return Err(Error::Unavailable);
            }
            Ok(())
        }
        [flag, dir] if flag == "--console" || flag == "--read-only" || flag == "--managed" => {
            let owner = process_user()?;
            if owner == sha256(&SYSTEM_SID) {
                return Err(Error::Access);
            }
            let pid = std::process::id();
            let server = Server {
                pipe: create(Some(pid))?,
                store: storage::Store::preview(PathBuf::from(dir))?,
                preview: Some(owner),
                readonly: flag == "--read-only",
                mode: AccessMode::Journal,
            };
            if flag == "--managed" {
                // This child only serves a preview journal. Its private stdin closes
                // with the launcher. SCM and standalone mode never depend on a GUI.
                std::thread::Builder::new()
                    .spawn(|| {
                        use std::io::Read;
                        let _ = std::io::stdin().read(&mut [0u8; 1]);
                        STOP.store(true, Ordering::Release);
                    })
                    .map_err(|_| Error::Unavailable)?;
            }
            println!("VPN Guard preview PID {pid}");
            server.serve()
        }
        _ => Err(Error::Invalid),
    }
}
