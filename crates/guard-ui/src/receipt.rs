// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use guard_runtime::profile_operations::{Kind, Operation, Outcome};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
const BAD: &str =
    "Не удалось проверить локальный ID операции. Исход неизвестен. Не повторяйте команду.";
pub(super) fn path() -> Result<std::path::PathBuf> {
    Ok(directory()?.join("tcp-pending.v1"))
}

fn read(path: &std::path::Path, remove: Option<Operation>) -> Result<Option<Operation>> {
    let access = FILE_GENERIC_READ | if remove.is_some() { DELETE } else { 0 };
    let mut f = match fs::File::options()
        .access_mode(access)
        .read(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && remove.is_none() => return Ok(None),
        Err(_) => return Err(BAD),
    };
    let meta = f.metadata().map_err(|_| BAD)?;
    if !meta.is_file()
        || meta.len() != 101
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(BAD);
    }
    let mut b = [0; 101];
    f.read_exact(&mut b).map_err(|_| BAD)?;
    let op = Operation::decode(&b).map_err(|_| BAD)?;
    if let Some(expected) = remove {
        if op != expected {
            return Err(BAD);
        }
        let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: user mode. Mark only the exclusively opened, rechecked file.
        // The file handle and disposition buffer stay live until the call returns.
        if unsafe {
            SetFileInformationByHandle(
                f.as_raw_handle() as isize,
                FileDispositionInfo,
                (&info as *const FILE_DISPOSITION_INFO).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        } == 0
        {
            return Err(BAD);
        }
    }
    Ok(Some(op))
}
pub(super) fn load() -> Result<Option<Operation>> {
    read(&path()?, None)
}
pub(super) fn clear(op: Operation) -> Result<()> {
    read(&path()?, Some(op)).map(|_| ())
}
pub(super) fn describe(op: Operation, outcome: Option<Outcome>) -> String {
    let what = match op.target.kind {
        Kind::Approve => "Утверждение",
        Kind::Revoke => "Отзыв",
    };
    let state = match outcome {
        Some(Outcome::Recorded) => "Служба записала изменение. Это история операции.",
        Some(Outcome::Rejected) => "Служба отклонила команду до записи.",
        _ => "Результат неизвестен. Не повторяйте команду. Проверьте статус позже.",
    };
    format!(
        "{what} • ID {}\nОтпечаток {}\n{state}",
        hex(&op.id),
        hex(&op.target.profile)
    )
}
#[test]
fn remember_and_clear_only_exact_operation() {
    use guard_runtime::profile_operations::{Target, client};
    let op = Operation {
        id: client::system_id().unwrap(),
        target: Target {
            owner: [1; 32],
            profile: [2; 32],
            revision: 3,
            sequence: 4,
            kind: Kind::Approve,
        },
    };
    let file = std::env::current_dir()
        .unwrap()
        .join(format!("test-{}.pending", hex(&op.id)));
    client::remember(&file, &op.encode()).unwrap();
    assert!(read(&file, Some(Operation { id: [0; 16], ..op })).is_err());
    assert_eq!(read(&file, None).unwrap(), Some(op));
    assert!(describe(op, None).contains("неизвестен"));
    assert!(describe(op, Some(Outcome::Recorded)).contains("история"));
    read(&file, Some(op)).unwrap();
    assert!(!file.exists());
}
