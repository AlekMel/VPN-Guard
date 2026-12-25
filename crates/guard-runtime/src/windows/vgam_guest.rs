// SPDX-License-Identifier: GPL-3.0-only
//! Disposable VGAM guest only. A measurement is never an admission input.
use super::*;
use approval::{Action, Phase, Profile};
const APP: &str = r"C:\Program Files\VG-Lab\vg-image-test.exe";
const CORE: &str = r"C:\Program Files\VG-Lab\vg-carrier-test.exe";
pub(super) const PING: &[u8] = b"VGML1?";
pub(super) const RUN: &[u8] = b"VGML1!";
pub(super) const CHECK: &[u8] = b"VGML1.";
const REV: u64 = 1;

#[test]
fn fresh_offline_record_needs_owner_and_explicit_approval() {
    use approval::Record;
    let (mut base, mut p) = approval::tests::fixture();
    p.app.path = APP.into();
    p.carrier.path = CORE.into();
    p.creator = p.carrier.clone();
    p.dns = sha256(b"VGAM offline fixture - no resolver");
    base.current.rules[0].path = sha256(APP.to_ascii_lowercase().as_bytes());
    let owner = base.owner;
    let save = Request::Save(0, base.current);
    let j = Journal::default().change(&save, true, owner).unwrap();
    assert_eq!(j.revision, REV);
    assert!(j.change(&save, true, owner).is_err());
    let r = Record::default()
        .next(&j, owner, true, Action::Draft(p.clone()))
        .unwrap();
    assert!(
        r.next(&j, owner, false, Action::Approve(p.clone()))
            .is_err()
    );
    assert!(
        r.next(
            &j,
            owner,
            true,
            Action::Approve(Profile {
                user: [3; 32],
                ..p.clone()
            })
        )
        .is_err()
    );
    let approved = r.next(&j, owner, true, Action::Approve(p.clone())).unwrap();
    assert_eq!(approved.seq, 2);
    assert!(approved.dns_binding.is_none());
    assert!(!approved.allows(&j, &p, None));
    assert!(approved.allows(&j, &p, Some(approved)));
    p.carrier = p.app.clone();
    assert!(p.fingerprint().is_err());
}

#[test]
fn offline_diagnostic_requires_epoch_and_matching_reset() {
    assert!(block_path(APP) && block_path(CORE));
    assert!(!block_path(r"C:\VG-Lab\vg-image-test.exe"));
    assert!(APP.ends_with(r"\VG-Lab\vg-image-test.exe"));
    assert_ne!(APP, CORE);
    let mut t = Tracker::default();
    let mut sample = network::Network {
        revision: REV,
        serial: 0,
        event: Default::default(),
        v4: guard_vpn::monitor::Path::Unknown,
        v6: guard_vpn::monitor::Path::Unknown,
        wifi: network::Wifi::Unknown,
        doh: guard_dns::PolicyHint::Unknown,
        cores: 8,
        virtual_dns: 0,
        dns_routes: 0,
        pair: network::Pair::Missing,
        vpn_rules: 1,
        alternate_dns: false,
        changes: Default::default(),
    };
    let before = t.finish(None, sample);
    let review = network::Review {
        network: t.finish(None, sample),
        image_matches: true,
        process_seen: true,
        wfp_block: Some(true),
        driver: network::Driver::Reset,
    };
    let mut out = review.checked(before, true).unwrap().encode();
    assert!(partial(&out).is_err());
    out.push(0);
    assert!(partial(&out).is_err());
    out[40] = 1;
    assert!(partial(&out).is_ok());
    let offer = [RUN, &7u64.to_le_bytes()].concat();
    let mut response = [out.as_slice(), &7u64.to_le_bytes()].concat();
    assert_eq!(correlate(&offer, &response).unwrap(), out);
    assert!(correlate(&offer, &[]).is_err());
    response[41] ^= 1;
    assert!(correlate(&offer, &response).is_err());
    for i in [36, 37, 38, 39] {
        let mut bad = out.clone();
        bad[i] = 0;
        assert!(partial(&bad).is_err());
    }
    sample.serial = 100;
    assert!(review.checked(sample, true).is_err());
    assert!(epoch_pair(None, None).is_err());
    assert!(epoch_pair(Some(1), Some(2)).is_err());
    assert_eq!(epoch_pair(Some(1), Some(1)), Ok(1));
}

fn partial(out: &[u8]) -> Result<()> {
    if out.len() != 41 || out[40] != 1 {
        return Err(Error::Unavailable);
    }
    let r = network::Review::decode(&out[..40], REV)?;
    if r.driver != network::Driver::Reset
        || !r.process_seen
        || !r.image_matches
        || r.wfp_block != Some(true)
    {
        return Err(Error::Unverified);
    }
    Ok(())
}
fn epoch_pair(a: Option<u64>, b: Option<u64>) -> Result<u64> {
    a.filter(|v| *v != 0 && *v != u64::MAX && Some(*v) == b)
        .ok_or(Error::Unavailable)
}
pub(super) fn ping() -> Result<Vec<u8>> {
    let epoch = epoch_pair(watch::epoch(), watch::epoch())?;
    Ok([PING, &epoch.to_le_bytes()].concat())
}
pub(super) fn validated_reset(active: &enrollment::Active, who: [u8; 32]) -> Result<Request> {
    let mut ch = active.channel();
    let ticket = ch.preconnect_ticket().ok_or(Error::Conflict)?;
    // A read-only readiness check may not revoke an existing decision.
    ch.finish_diagnostic();
    let (p, _) = ticket.current().ok_or(Error::Unverified)?;
    if p.user != who || p.app.path != APP || p.carrier.path != CORE || p.creator != p.carrier {
        return Err(Error::Conflict);
    }
    let images = identity::hold_image()?;
    let file = images.last().ok_or(Error::Unverified)?;
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Unverified)?;
    if bytes.len() > 16 * 1024 * 1024 || sha256(&bytes) != p.driver || ticket.current().is_none() {
        return Err(Error::Unverified);
    }
    Ok(Request::DriverReset(REV, APP.into()))
}

fn check_epoch() -> Result<u64> {
    service_epoch(PING)
}
fn service_epoch(query: &[u8]) -> Result<u64> {
    let b = send_frame(None, query, 18, 5000)?;
    let data = b.strip_prefix(PING).ok_or(Error::Unsupported)?;
    Ok(u64::from_le_bytes(
        data.try_into().map_err(|_| Error::Invalid)?,
    ))
}
fn digest(var: &str) -> Result<[u8; 32]> {
    let text = std::env::var(var).map_err(|_| Error::Invalid)?;
    if text.len() != 64 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Invalid);
    }
    let value = std::array::from_fn(|i| {
        u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).expect("ASCII hex")
    });
    (value != [0; 32]).then_some(value).ok_or(Error::Invalid)
}
fn images(owner: [u8; 32]) -> Result<(Policy, Profile)> {
    let (a, file) =
        instance::fixture_image(APP.into(), digest("VG_PIN_A")?).ok_or(Error::Unverified)?;
    let (b, _) =
        instance::fixture_image(CORE.into(), digest("VG_PIN_B")?).ok_or(Error::Unverified)?;
    if a.sha256 != digest("VG_HASH_A")? || b.sha256 != digest("VG_HASH_B")? || a.sha256 == b.sha256
    {
        return Err(Error::Unverified);
    }
    let rule = Rule {
        path: sha256(APP.to_ascii_lowercase().as_bytes()),
        image: a.sha256,
        file,
        mode: 1,
    };
    // Unbound VGA2 lab fixture only. No DNS row, Gate provider, or route.
    let p = Profile {
        user: owner,
        app: a,
        creator: b.clone(),
        carrier: b,
        rule: 5,
        peer: "93.184.216.34:443".parse().unwrap(),
        physical: 2,
        tun: 3,
        driver: digest("VG_HASH_SYS")?,
        dns_profile: 5,
        dns: sha256(b"VGAM offline fixture - no resolver"),
    };
    p.fingerprint()?;
    barrier::profile_image(p.app.key())?;
    barrier::profile_image(p.carrier.key())?;
    Ok((
        Policy {
            adapter: [0; 16],
            rules: vec![rule],
        },
        p,
    ))
}

fn pair(p: &Profile) -> Result<()> {
    let a =
        kext::application(APP, p.user, &kext::AppFailure::default()).ok_or(Error::Unverified)?;
    let b =
        kext::application(CORE, p.user, &kext::AppFailure::default()).ok_or(Error::Unverified)?;
    if a.pid().is_none()
        || b.pid().is_none()
        || a.pid() == b.pid()
        || a.session() != b.session()
        || !a.alive()
        || !b.alive()
    {
        return Err(Error::Unverified);
    }
    Ok(())
}

pub fn guest() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [cmd] = args.as_slice() else {
        return Err(Error::Invalid);
    };
    if std::fs::read_to_string(r"C:\Program Files\VG-Lab\restored.txt")
        .ok()
        .as_deref()
        .map(str::trim)
        != Some("VGAM-OFFLINE-RESTORED")
    {
        return Err(Error::Access);
    }
    let epoch = check_epoch()?;
    let owner = process_user()?;
    let status = request(None, &Request::Status)?;
    if !status.writable {
        return Err(Error::Access);
    }
    let (policy, p) = images(owner)?;
    epoch_pair(Some(epoch), Some(check_epoch()?))?;
    println!("LAB epoch={epoch} revision={} NO_GRANT", status.revision);
    if status.revision == 0 && status.count == 0 {
        match cmd.as_str() {
            "check-clean" => return Ok(()),
            "save" => {
                request(None, &Request::Save(0, policy))?;
                return Ok(());
            }
            _ => return Err(Error::Invalid),
        }
    }
    if status.revision != REV || status.count != 1 {
        return Err(Error::Conflict);
    }
    let d = profile_status()?;
    if d.owner != owner || d.revision != REV {
        return Err(Error::Conflict);
    }
    let hash = p.fingerprint()?;
    println!(
        "TCP {:?} seq={} live={} manual VGA2",
        d.phase, d.sequence, d.confirmed
    );
    match cmd.as_str() {
        "draft" if d.phase == Phase::Empty && d.sequence == 0 => {
            change_profile(&d, Action::Draft(p))?;
        }
        "approve" if d.phase == Phase::Draft && d.sequence == 1 && d.fingerprint == hash => {
            change_profile(&d, Action::Approve(p))?;
        }
        "check" | "measure"
            if d.phase == Phase::Approved
                && d.confirmed
                && d.sequence == 2
                && d.fingerprint == hash =>
        {
            pair(&p)?;
            let r = vpn_review(None, REV, APP)?;
            if !r.image_matches
                || !r.process_seen
                || r.wfp_block != Some(true)
                || r.driver != network::Driver::Named
            {
                return Err(Error::Unverified);
            }
            epoch_pair(Some(epoch), Some(check_epoch()?))?;
            epoch_pair(Some(epoch), Some(service_epoch(CHECK)?))?;
            println!("PRECHECK ONLY. Callback registration and load mapping unknown.");
            if cmd == "measure" {
                let data = send_frame(None, RUN, 41, 15000)?;
                partial(&data)?;
                epoch_pair(Some(epoch), Some(check_epoch()?))?;
                println!("VGAM Partial, Reset verified. Mapping UNKNOWN. NO_GRANT");
            }
        }
        _ => return Err(Error::Conflict),
    }
    Ok(())
}

// Private lab channel. The service picks a nonce and waits for automatic
// echo before Session::diagnose begins. VGAM remains 88/32 bytes.
pub(super) fn announce(pipe: &Handle) -> Result<std::num::NonZeroU64> {
    let tag = kext::client::fresh().ok_or(Error::Unavailable)?;
    let offered = [RUN, &tag.get().to_le_bytes()].concat();
    write(pipe, &offered)?;
    if read(pipe, offered.len(), 1000)? != offered {
        return Err(Error::Conflict);
    }
    Ok(tag)
}
fn correlate(offer: &[u8], answer: &[u8]) -> Result<Vec<u8>> {
    if offer.len() != 14
        || !offer.starts_with(RUN)
        || offer[6..] == [0; 8]
        || answer.len() != 49
        || answer[41..] != offer[6..]
    {
        return Err(Error::Unverified);
    }
    partial(&answer[..41])?;
    Ok(answer[..41].to_vec())
}
pub(super) fn receive(pipe: &Handle) -> Result<Vec<u8>> {
    use std::io::Write;
    write(pipe, RUN)?;
    let offer = read(pipe, 18, 15000)?;
    let tag = u64::from_le_bytes(
        offer
            .strip_prefix(RUN)
            .ok_or(Error::Unavailable)?
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    if tag == 0 {
        return Err(Error::Unverified);
    }
    println!("VGAM BEFORE {tag:016x}");
    std::io::stdout().flush().map_err(|_| Error::Unavailable)?;
    write(pipe, &offer)?;
    let reply = read(pipe, 49, 15000)?;
    let result = correlate(&offer, &reply)?;
    println!("VGAM AFTER_RESET {tag:016x}");
    Ok(result)
}
