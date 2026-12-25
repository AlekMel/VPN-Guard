// SPDX-License-Identifier: GPL-3.0-only
#[cfg(test)]
mod tests {
    use super::*;
    fn rule() -> Rule {
        Rule {
            path: r"C:\Test\browser.exe".into(),
            id: 1,
            hash: "ab".repeat(32),
            mode: Mode::Direct,
            hold: false,
        }
    }
    #[test]
    fn no_silent_reapproval() {
        let mut r = rule();
        assert!(!r.observe(Some((1, r.hash.clone()))));
        assert!(r.observe(Some((2, r.hash.clone()))));
        assert!(r.hold);
        r.observe(Some((1, r.hash.clone())));
        assert!(r.hold);
    }
    #[test]
    fn missing_or_replaced_image_is_held() {
        for observed in [None, Some((1, "cc".repeat(32)))] {
            let mut r = rule();
            assert!(r.observe(observed));
            assert!(r.hold)
        }
    }
    #[test]
    fn corrupt_or_duplicate_data_rejected() {
        let mut db = Draft::default();
        db.rules.push(rule());
        let raw = db.encode();
        assert_eq!(Draft::parse(&raw).unwrap(), db);
        assert!(Draft::parse(&raw.replace("browser", "other")).is_err());
        db.rules.push(rule());
        assert!(Draft::parse(&db.encode()).is_err());
    }
    #[test]
    fn stale_writers_and_corrupt_files_cannot_overwrite() {
        let dir = std::env::temp_dir().join(format!("vg-store-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mut first = Store::open(dir.clone()).unwrap();
        let mut stale = Store::open(dir.clone()).unwrap();
        first
            .save(Draft {
                rules: vec![rule()],
                ..Default::default()
            })
            .unwrap();
        assert!(stale.save(Draft::default()).is_err());
        assert_eq!(Store::open(dir.clone()).unwrap().data, first.data);
        std::fs::write(dir.join("draft.txt"), b"broken").unwrap();
        assert!(first.save(Draft::default()).is_err());
        assert!(Store::open(dir.clone()).is_err());
        for entry in std::fs::read_dir(&dir).unwrap() {
            std::fs::remove_file(entry.unwrap().path()).unwrap()
        }
        std::fs::remove_dir(dir).unwrap();
    }
}

use guard_policy::catalog::ImageProof;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
pub fn digest(b: &[u8]) -> String {
    guard_driver_api::sha256(b)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Vpn,
    Direct,
    Block,
}
impl Mode {
    pub fn title(self) -> &'static str {
        match self {
            Self::Vpn => "Только VPN",
            Self::Direct => "Напрямую",
            Self::Block => "Запрет",
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::Vpn => Self::Direct,
            Self::Direct => Self::Block,
            Self::Block => Self::Vpn,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub path: String,
    pub id: u128,
    pub hash: String,
    pub mode: Mode,
    pub hold: bool,
}
impl Rule {
    pub fn observe(&mut self, observed: Option<(u128, String)>) -> bool {
        let proof = match observed {
            Some((id, hash)) if id == self.id && hash == self.hash => ImageProof::Match,
            Some(_) => ImageProof::Replaced,
            None => ImageProof::Unknown,
        };
        let changed = !self.hold && proof != ImageProof::Match;
        self.hold |= changed;
        changed
    }
    pub fn name(&self) -> &str {
        self.path.rsplit('\\').next().unwrap_or("")
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Draft {
    pub wifi: String,
    pub rules: Vec<Rule>,
    pub events: Vec<String>,
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub fn local_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3
        && b.len() <= 1024
        && b[0].is_ascii_alphabetic()
        && b[1..3] == *b":\\"
        && !path[3..].contains([':', '/'])
        && !path.chars().any(char::is_control)
        && !path[3..].split('\\').any(|p| matches!(p, "" | "." | ".."))
}
impl Draft {
    pub fn log(&mut self, s: &str) {
        self.events
            .insert(0, format!("{}   {}", super::probe::time(), s));
        self.events.truncate(64)
    }
    fn encode(&self) -> String {
        let mut body = format!("VG1\t{}\n", self.wifi);
        for r in &self.rules {
            body += &format!(
                "R\t{}\t{}\t{}\t{}\t{}\n",
                r.path,
                r.id,
                r.hash,
                r.mode.title(),
                u8::from(r.hold)
            );
        }
        for e in &self.events {
            body += &format!("E\t{e}\n")
        }
        format!("{}\n{body}", digest(body.as_bytes()))
    }
    fn parse(raw: &str) -> io::Result<Self> {
        let (hash, body) = raw.split_once('\n').ok_or_else(invalid)?;
        if raw.len() > 262144 || digest(body.as_bytes()) != hash {
            return Err(invalid());
        }
        let mut lines = body.lines();
        let wifi = lines
            .next()
            .and_then(|s| s.strip_prefix("VG1\t"))
            .ok_or_else(invalid)?;
        if wifi.len() > 256 || wifi.chars().any(char::is_control) {
            return Err(invalid());
        }
        let mut d = Self {
            wifi: wifi.into(),
            ..Default::default()
        };
        for line in lines {
            let fields: Vec<_> = line.split('\t').collect();
            match fields.as_slice() {
                ["R", path, id, hash, mode, hold]
                    if d.rules.len() < 128
                        && local_path(path)
                        && path.to_ascii_lowercase().ends_with(".exe")
                        && hash.len() == 64
                        && hash.bytes().all(|b| b.is_ascii_hexdigit())
                        && !d
                            .rules
                            .iter()
                            .any(|r| r.path.to_lowercase() == path.to_lowercase()) =>
                {
                    let mode = [Mode::Vpn, Mode::Direct, Mode::Block]
                        .into_iter()
                        .find(|m| m.title() == *mode)
                        .ok_or_else(invalid)?;
                    let id = id.parse().map_err(|_| invalid())?;
                    if id == 0 {
                        return Err(invalid());
                    }
                    d.rules.push(Rule {
                        path: path.to_string(),
                        id,
                        hash: hash.to_string(),
                        mode,
                        hold: match *hold {
                            "0" => false,
                            "1" => true,
                            _ => return Err(invalid()),
                        },
                    });
                }
                ["E", event]
                    if d.events.len() < 64
                        && event.len() <= 512
                        && !event.chars().any(char::is_control) =>
                {
                    d.events.push(event.to_string())
                }
                _ => return Err(invalid()),
            }
        }
        Ok(d)
    }
}
pub fn root() -> io::Result<PathBuf> {
    data_dir(std::env::args_os().nth(1).is_some_and(|s| s == "--console"))
}
pub fn data_dir(preview: bool) -> io::Result<PathBuf> {
    let p = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or_else(invalid)?).join(if preview {
        "VpnGuardPreview"
    } else {
        "VpnGuard"
    });
    if !p.is_absolute() {
        return Err(invalid());
    }
    fs::create_dir_all(&p)?;
    Ok(p)
}
fn read(dir: &Path) -> io::Result<Option<String>> {
    match File::open(dir.join("draft.txt")) {
        Ok(file) => {
            let mut body = String::new();
            file.take(262145).read_to_string(&mut body)?;
            Ok(Some(body))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
pub struct Store {
    dir: PathBuf,
    raw: Option<String>,
    pub data: Draft,
}
impl Store {
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        let raw = read(&dir)?;
        let data = raw
            .as_deref()
            .map(Draft::parse)
            .transpose()?
            .unwrap_or_default();
        Ok(Self { dir, raw, data })
    }
    pub fn save(&mut self, next: Draft) -> io::Result<()> {
        let raw = next.encode();
        if Draft::parse(&raw)? != next {
            return Err(invalid());
        }
        let _lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .share_mode(0)
            .open(self.dir.join("writer.lock"))?;
        if read(&self.dir)? != self.raw {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let tmp = self.dir.join(format!(
            "draft-{}-{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut f = File::create_new(&tmp)?;
        let result = (|| {
            f.write_all(raw.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, self.dir.join("draft.txt"))
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(tmp);
            return Err(e);
        }
        self.data = next;
        self.raw = Some(raw);
        Ok(())
    }
}
