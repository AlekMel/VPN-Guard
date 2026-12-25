// SPDX-License-Identifier: GPL-3.0-only
//! Bounded subset of schema 2. Validation and preview cannot activate a policy.
#![forbid(unsafe_code)]
mod diff;
mod schema;
mod validate;
pub use diff::{Change, Preview, diff};
use schema::{Row, Value};
use std::collections::BTreeMap;
pub use validate::{endpoint_candidate, parse};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ErrorKind {
    ParseError,
    SchemaError,
    UnresolvedEnrollment,
    Unsupported,
    Conflict,
    RevisionMismatch,
    EvidenceMissing,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    pub path: String,
}
impl Error {
    pub fn advice(&self) -> &'static str {
        use ErrorKind::*;
        match self.kind {
            ParseError => "Ошибка формата. Сверьте тип и синтаксис с шаблоном.",
            SchemaError => "Неверное поле. Проверьте обязательные значения и ограничения.",
            UnresolvedEnrollment => {
                "Шаблон. Завершите регистрацию и замените демонстрационные значения."
            }
            Unsupported => "Режим не поддерживается. Используйте строгую схему 2.",
            Conflict => "Конфликт. Оставьте одно правило для условия.",
            RevisionMismatch => "Ревизия устарела. Обновите снимок перед сравнением.",
            EvidenceMissing => "Нет подтверждения. Требуется независимая проверка службой.",
        }
    }
}
fn fail<T>(kind: ErrorKind, path: &str) -> Result<T, Error> {
    Err(Error {
        kind,
        path: path.into(),
    })
}

#[derive(PartialEq, Eq)]
pub struct Draft {
    revision: u64,
    root: Row,
    vpn: Row,
    endpoints: Vec<Row>,
    links: BTreeMap<String, Row>,
    apps: BTreeMap<String, Row>,
    missing: Vec<String>,
}
impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Draft")
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct Checked<'a>(&'a Draft);
impl Checked<'_> {
    pub fn revision(&self) -> u64 {
        self.0.revision
    }
}
impl Draft {
    pub fn validate(&self, current: u64) -> Result<Checked<'_>, Error> {
        self.verify(current, |_| false)
    }
    // A provider must authenticate the complete candidate. No provider is installed.
    fn verify(
        &self,
        current: u64,
        evidence: impl FnOnce(&Self) -> bool,
    ) -> Result<Checked<'_>, Error> {
        if self.revision <= current {
            return fail(ErrorKind::RevisionMismatch, "revision");
        }
        if let Some(p) = self.missing.first() {
            return fail(ErrorKind::UnresolvedEnrollment, p);
        }
        if !evidence(self) {
            return fail(ErrorKind::EvidenceMissing, "policy");
        }
        Ok(Checked(self))
    }

    /// Private input to a future standard digest. Never include these bytes in logs.
    pub fn canonical(&self) -> Vec<u8> {
        fn put(buf: &mut Vec<u8>, s: &str) {
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes())
        }
        let mut b = b"VG-CAN-2".to_vec();
        for (tag, row) in [(0, &self.root), (1, &self.vpn)]
            .into_iter()
            .chain(self.endpoints.iter().map(|r| (2, r)))
            .chain(self.links.values().map(|r| (3, r)))
            .chain(self.apps.values().map(|r| (4, r)))
        {
            b.extend([tag, row.len() as u8]);
            for (k, v) in row {
                put(&mut b, k);
                match v {
                    Value::Text(s) => {
                        b.push(0);
                        put(&mut b, s)
                    }
                    Value::Number(n) => {
                        b.push(1);
                        b.extend(n.to_le_bytes())
                    }
                    Value::Off => b.push(2),
                    Value::List(items) => {
                        b.extend([3, items.len() as u8]);
                        for s in items {
                            put(&mut b, s)
                        }
                    }
                }
            }
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_separate_provider_can_confirm_a_candidate() {
        let text = include_str!("../../../examples/policy.example.toml")
            .replace("enroll:", "test-")
            .replace("192.0.2.10", "3000::cafe")
            .replace("Example", "Fixture")
            .replace("test-owner", &format!("S-1-{}-21-1-2-3-1000", 5))
            .replace("test-image-digest", &"a".repeat(64));
        let p = parse(text.as_bytes()).unwrap();
        assert_eq!(p.validate(0).unwrap_err().kind, ErrorKind::EvidenceMissing);
        let fixture = p.canonical();
        assert_eq!(
            p.verify(0, |x| x.canonical() == fixture)
                .unwrap()
                .revision(),
            1
        );
    }
}
