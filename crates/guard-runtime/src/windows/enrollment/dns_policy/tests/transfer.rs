// SPDX-License-Identifier: GPL-3.0-only
//! Test-only independent destination. No SCM, registry or production import path.
use super::*;
use crate::approval::{Action, Profile, Record};
use std::{fs, io::Write, path::PathBuf};

struct Disk(PathBuf);
impl Disk {
    fn new() -> Self {
        let dir = std::env::current_dir().unwrap().join(format!(
            "draft-test-{:032x}",
            u128::from_le_bytes(super::super::nonce().unwrap()[..16].try_into().unwrap())
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn put(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let mut f = fs::File::create_new(self.0.join(name)).map_err(|_| Error::Storage)?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|_| Error::Storage)?;
        if self.read(name)? != bytes {
            return Err(Error::Storage);
        }
        Ok(())
    }
    fn read(&self, name: &str) -> Result<Vec<u8>> {
        fs::read(self.0.join(name)).map_err(|_| Error::Storage)
    }
}
impl Drop for Disk {
    fn drop(&mut self) {
        for name in ["backup", "candidate", "commit"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        fs::remove_dir(&self.0).unwrap();
    }
}

struct Source {
    journal: Journal,
    old: Record,
    profile: Profile,
    admin: Caller,
    session: super::super::super::Session,
    dns: Memory,
    owner: Caller,
}
impl Source {
    fn new() -> Self {
        let (journal, owner, admin, session, dns, profile) = tcp_fixture();
        let old = Record::default()
            .next(&journal, owner.id, false, Action::Draft(profile.clone()))
            .unwrap();
        Self {
            journal,
            old,
            profile,
            admin,
            session,
            dns,
            owner,
        }
    }
    fn check(&self) -> Result<()> {
        if !self.admin.admin
            || self.admin.id == [0; 32]
            || self.owner.id != self.journal.owner
            || self.old.phase != Phase::Draft
            || self.old.dns_binding.is_some()
        {
            return Err(Error::Access);
        }
        // Recreate only the owner-authored draft to verify journal, sequence and full VGP2.
        let mut prior = Record::default();
        prior.seq = self.old.seq.checked_sub(1).ok_or(Error::Conflict)?;
        let expected = prior.next(
            &self.journal,
            self.owner.id,
            false,
            Action::Draft(self.profile.clone()),
        )?;
        if expected != self.old {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn inspect(&self, disk: &Disk) -> Result<Digest> {
        self.check()?;
        let backup = Record::decode(&disk.read("backup")?)?;
        let candidate = Record::decode(&disk.read("candidate")?)?;
        let mut expected = Record::default().next(
            &self.journal,
            self.owner.id,
            false,
            Action::Draft(self.profile.clone()),
        )?;
        expected.dns_binding = candidate.dns_binding;
        if backup != self.old
            || candidate != expected
            || candidate.dns_binding.is_none()
            || self.dns.0 != self.session.policy.live
            || !self
                .session
                .policy
                .accepts(&self.journal, candidate, &self.profile)
        {
            return Err(Error::Conflict);
        }
        let mut b = backup.encode();
        b.extend(candidate.encode());
        b.extend(self.admin.id);
        Ok(sha256(&b))
    }
    fn prepare(&mut self, disk: &Disk) -> Result<Digest> {
        self.check()?;
        for name in ["backup", "candidate", "commit"] {
            if disk.0.join(name).try_exists().map_err(|_| Error::Storage)? {
                return Err(Error::Conflict);
            }
        }
        let fresh = Record::default();
        let data = tcp_command(
            &mut self.session,
            &mut self.dns,
            &self.journal,
            self.owner,
            fresh,
            &self.profile,
            7,
        );
        // Only a new destination is passed to the actual bound-draft handler.
        self.session.tcp_request(
            &self.journal,
            fresh,
            self.owner,
            &data,
            &mut self.dns,
            |next| {
                disk.put("backup", &self.old.encode())?;
                disk.put("candidate", &next.encode())
            },
        )?;
        self.inspect(disk)
    }
    fn commit(&self, disk: &Disk, reviewed: Digest) -> Result<()> {
        if reviewed != self.inspect(disk)? {
            return Err(Error::Conflict);
        }
        disk.put("commit", &reviewed)?;
        self.recover(disk)
    }
    // Read only. No fallback to the legacy backup, no replay, no live approval.
    fn recover(&self, disk: &Disk) -> Result<()> {
        if disk.read("commit")? != self.inspect(disk)? {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

#[test]
fn separate_publication_and_lost_ack_keep_the_source_intact() {
    let mut src = Source::new();
    let original = (src.old.encode(), src.journal.encode());
    let disk = Disk::new();
    let reviewed = src.prepare(&disk).unwrap();
    assert!(src.recover(&disk).is_err());
    src.commit(&disk, reviewed).unwrap();
    src.recover(&disk).unwrap();
    assert!(src.commit(&disk, reviewed).is_err());
    assert!(src.prepare(&disk).is_err());
    assert_eq!(disk.read("backup").unwrap(), original.0);
    assert_eq!((src.old.encode(), src.journal.encode()), original);
    let next = Record::decode(&disk.read("candidate").unwrap()).unwrap();
    assert_eq!(next.phase, Phase::Draft);
    assert!(next.transition_to(false).is_err());
    assert!(
        next.next(
            &src.journal,
            src.owner.id,
            false,
            Action::Draft(src.profile.clone())
        )
        .is_err()
    );
    src.session = super::super::super::Session::new();
    assert!(src.recover(&disk).is_err());
}

#[test]
fn interruptions_and_uncertain_publication_never_restore_a_decision() {
    for stage in 0..10 {
        let mut src = Source::new();
        let disk = Disk::new();
        let original = src.old.encode();
        if stage == 0 {
            disk.put("backup", &original).unwrap();
            assert!(src.prepare(&disk).is_err());
        } else {
            let ticket = src.prepare(&disk).unwrap();
            match stage {
                1 => src.admin.admin = false,
                2 => src.journal.revision += 1,
                3 => {
                    src.old = src
                        .old
                        .next(&src.journal, src.owner.id, false, Action::Revoke)
                        .unwrap()
                }
                4 => src.dns.0 = None,
                5 => fs::write(disk.0.join("candidate"), [0]).unwrap(),
                6 => fs::write(disk.0.join("backup"), [0]).unwrap(),
                7 => disk.put("commit", &ticket[..9]).unwrap(),
                8 => src.admin.id = src.owner.id,
                _ => src.profile.dns[0] ^= 1,
            }
            assert!(src.commit(&disk, ticket).is_err());
            if stage != 7 {
                assert!(!disk.0.join("commit").exists())
            }
        }
        assert!(src.recover(&disk).is_err());
        if stage != 6 {
            assert_eq!(disk.read("backup").unwrap(), original)
        }
    }
}

#[test]
fn approved_or_revoked_source_cannot_be_imported() {
    let mut src = Source::new();
    let disk = Disk::new();
    src.old = src
        .old
        .next(
            &src.journal,
            src.admin.id,
            true,
            Action::Approve(src.profile.clone()),
        )
        .unwrap();
    assert!(src.prepare(&disk).is_err());
    src.old = src
        .old
        .next(&src.journal, src.owner.id, false, Action::Revoke)
        .unwrap();
    assert!(src.prepare(&disk).is_err());
    assert_eq!(fs::read_dir(&disk.0).unwrap().count(), 0);
}
