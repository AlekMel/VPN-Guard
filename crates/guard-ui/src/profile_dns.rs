// SPDX-License-Identifier: GPL-3.0-only
//! The DNS page edits intent only. No configuration of Windows resolvers.
use super::*;
use guard_runtime::dns_policy::{self as api, Change, Policy};
type Pair = (u64, [u8; 32]);
type Reply<T> = std::result::Result<T, Error>;
const UNKNOWN_DNS: &str =
    "Нет свежего ответа DNS. Проверьте службу и её версию. Решение неизвестно.";
const STALE: &str = "Профиль DNS изменился или не подтверждён в этом сеансе. Запросите его заново.";
const UNCLEAR: &str = "Исход записи DNS неизвестен. Не повторяйте её. Нажмите «Просмотреть» после восстановления связи.";
const CANCEL: &str = "Действие отменено. Данные не заменены.";
struct Snapshot<T> {
    token: T,
    owner: [u8; 32],
    revision: u64,
    sequence: u64,
    current: bool,
    confirmed: bool,
    phase: Phase,
    policy: Option<Policy>,
}
trait Channel: Send + Clone + 'static {
    type Ticket: Send + 'static;
    fn read(self) -> Reply<Snapshot<Self::Ticket>>;
    fn write(self, t: Self::Ticket, c: Change) -> Reply<()>;
    fn check(self, t: Self::Ticket, p: Policy) -> Reply<Pair>;
}
#[derive(Clone, Copy)]
struct Machine;
impl Channel for Machine {
    type Ticket = api::Review;
    fn read(self) -> Reply<Snapshot<Self::Ticket>> {
        let r = api::review()?;
        let journal = profile_status()?;
        if journal.owner != r.owner || journal.revision != r.revision {
            return Err(Error::Conflict);
        }
        Ok(Snapshot {
            owner: r.owner,
            revision: r.revision,
            sequence: r.sequence(),
            current: r.current,
            confirmed: r.confirmed,
            phase: r.phase(),
            policy: r.policy(),
            token: r,
        })
    }
    fn write(self, t: Self::Ticket, c: Change) -> Reply<()> {
        api::change(&t, c)
    }
    fn check(self, t: Self::Ticket, p: Policy) -> Reply<Pair> {
        api::recheck(&t, p)
    }
}

fn describe(p: Policy) -> String {
    let Policy::TunOnlyUdpTcp53 {
        number,
        tunnel,
        ipv4,
        ipv6,
    } = p;
    format!(
        "Профиль № {number}\nTUN {}\nIPv4   {ipv4}\nIPv6   {ipv6}\nТолько TUN · UDP и TCP 53 · без резерва",
        display_guid(tunnel)
    )
}
fn inputs(h: HWND) -> Result<[String; 2]> {
    let mut values = [String::new(), String::new()];
    for (i, s) in values.iter_mut().enumerate() {
        let mut buf = [0u16; 80];
        // SAFETY: user mode. Synchronous read into owned UTF-16 storage.
        let n = unsafe { GetDlgItemTextW(h, 114 + i as i32, buf.as_mut_ptr(), 80) } as usize;
        if n >= 79 {
            return Err("Введите только IP-адреса резолверов.");
        }
        *s = String::from_utf16(&buf[..n]).map_err(|_| INVALID)?;
    }
    Ok(values)
}

#[cfg(test)]
#[path = "profile_dns_cycle.rs"]
pub(super) mod cycle;

pub(super) fn run(h: HWND, id: i32) -> Result<&'static str> {
    #[cfg(test)]
    if let Some(result) = cycle::dispatch(h, id) {
        return result;
    }
    if !machine() {
        return Err("Предпросмотр. Нужна установленная служба и журнал владельца.");
    }
    execute(h, id, Machine, setup::admin(), |m, ask| dialog(h, m, ask))
}

fn execute<C: Channel>(
    h: HWND,
    id: i32,
    channel: C,
    admin: bool,
    ask: impl FnOnce(&str, bool) -> bool,
) -> Result<&'static str> {
    if id == 217 && !admin {
        return Err("Утверждает администратор. Откройте «Служба» → «Открыть от администратора».");
    }
    let v = fields(h)?;
    let addresses = inputs(h)?;
    let draft = if id == 216 {
        Some(Policy::TunOnlyUdpTcp53 {
            number: v[8]
                .parse::<u64>()
                .ok()
                .filter(|n| *n != 0)
                .ok_or("На странице «Сеть и DNS» укажите номер профиля DNS.")?,
            tunnel: guid(&v[10]).ok_or("На странице «Сеть и DNS» выберите TUN.")?,
            ipv4: addresses[0]
                .parse()
                .map_err(|_| "Введите IPv4 резолвера без порта.")?,
            ipv6: addresses[1]
                .parse()
                .map_err(|_| "Введите IPv6 резолвера без порта.")?,
        })
    } else {
        None
    };
    let reader = channel.clone();
    let read = exchange(h, false, move || Ok(reader.read())).map_err(|_| UNKNOWN_DNS)?;
    let r = read.map_err(|e| match e {
        Error::Access => {
            "Нет доступа к DNS. Нужны непустой журнал и права владельца или администратора."
        }
        Error::Conflict => STALE,
        _ => UNKNOWN_DNS,
    })?;
    let state = match r.phase {
        Phase::Empty => "нет записи",
        Phase::Revoked => "отозвана",
        _ if !r.current => "устарела",
        Phase::Draft => "черновик",
        Phase::Approved if r.confirmed => "подтверждена на момент чтения",
        Phase::Approved => "требуется повторное утверждение",
    };
    let details = format!(
        "Политика DNS · {state}\nВладелец (SHA-256)\n{}\nРедакция журнала {} · запись {}\n{}\n\nИзоляция DNS не проверена. Системный DNS не меняется.",
        hex(&r.owner),
        r.revision,
        r.sequence,
        r.policy.map(describe).unwrap_or_default()
    );
    if id == 215 {
        ask(&details, false);
        return Ok("Показан снимок на момент запроса. Для текущего состояния повторите просмотр.");
    }
    let unchanged = || {
        !EDITED.get()
            && !CLOSING.get()
            && fields(h).as_ref() == Ok(&v)
            && inputs(h).as_ref() == Ok(&addresses)
    };
    if id == 219 {
        let p = r.policy.ok_or(STALE)?;
        let Policy::TunOnlyUdpTcp53 { tunnel, .. } = p;
        if !r.current || !r.confirmed || r.phase != Phase::Approved {
            return Err(STALE);
        }
        if guid(&v[10]) != Some(tunnel) {
            return Err("GUID выбранного TUN не совпадает. Проверьте «Сеть и DNS».");
        }
        if !ask(
            &format!(
                "{details}\n\nЗаменить номер DNS и SHA-256 в форме после повторной сверки? Ручные значения этих двух полей будут заменены."
            ),
            true,
        ) || !unchanged()
        {
            return Err(CANCEL);
        }
        let pair = exchange(h, false, move || channel.check(r.token, p)).map_err(|_| STALE)?;
        if !unchanged() {
            return Err(CANCEL);
        }
        set(h, 108, &pair.0.to_string());
        set(h, 112, &hex(&pair.1));
        layout::select(h, 1);
        return Ok(
            "Номер и SHA-256 DNS вставлены после сверки. Сохраните форму. Изоляция DNS не проверена.",
        );
    }
    let (change, question) = match id {
        216 => {
            let p = draft.ok_or(INVALID)?;
            (
                Change::Draft(p),
                format!(
                    "Записать новый черновик вместо прежней записи?\n{}",
                    describe(p)
                ),
            )
        }
        217 if r.current && matches!(r.phase, Phase::Draft | Phase::Approved) => (
            Change::Approve(r.policy.ok_or(STALE)?),
            "Утвердить именно показанную запись службы в текущем сеансе?".into(),
        ),
        218 if matches!(r.phase, Phase::Draft | Phase::Approved) => {
            (Change::Revoke, "Отозвать показанную запись службы?".into())
        }
        _ => return Err(STALE),
    };
    if !ask(
        &format!("{details}\n\n{question}\nИзменение снимет активное подтверждение TCP."),
        true,
    ) || !unchanged()
    {
        return Err(CANCEL);
    }
    // No automatic replay. The API checks the original per-caller ticket on commit.
    let result =
        exchange(h, false, move || Ok(channel.write(r.token, change))).map_err(|_| UNCLEAR)?;
    match result {
        Ok(()) => {
            Ok("Служба приняла команду. Нажмите «Просмотреть». Проверка доставки не выполнялась.")
        }
        Err(Error::Access) => {
            Err("Недостаточно прав. Черновик создаёт владелец, утверждает администратор.")
        }
        Err(Error::Invalid) => {
            Err("Проверьте номер, TUN и адреса DNS. Нужны IPv4 и IPv6 без порта.")
        }
        Err(Error::Unsupported) => Err(explain(Error::Unsupported)),
        Err(Error::Conflict | Error::Unverified) => Err(STALE),
        _ => Err(UNCLEAR),
    }
}

#[cfg(test)]
pub(super) fn offline(h: HWND) {
    #[derive(Clone)]
    struct Failed(Error);
    impl Channel for Failed {
        type Ticket = ();
        fn read(self) -> Reply<Snapshot<()>> {
            Err(self.0)
        }
        fn write(self, _: (), _: Change) -> Reply<()> {
            panic!("unexpected write")
        }
        fn check(self, _: (), _: Policy) -> Reply<Pair> {
            panic!("unexpected check")
        }
    }
    let old = fields(h).unwrap();
    set(h, 114, "192.0.2.53");
    set(h, 115, "2001:db8::53");
    for err in [Error::Unavailable, Error::Invalid, Error::Unsupported] {
        for id in 215..=219 {
            assert!(!command(h, id, || {
                let result = execute(h, id, Failed(err), true, |_, _| {
                    panic!("unexpected confirmation")
                });
                assert_eq!(result, Err(UNKNOWN_DNS));
                result
            }));
            assert_eq!(fields(h).unwrap(), old);
        }
    }
}

#[cfg(test)]
pub(super) fn exercise(h: HWND) {
    use std::sync::mpsc::{Sender, channel};
    enum Event {
        Read(Sender<Reply<Snapshot<u64>>>),
        Write(u64, Change, Sender<Reply<()>>),
        Check(u64, Policy, Sender<Reply<Pair>>),
    }
    #[derive(Clone)]
    struct Mock(Sender<Event>);
    impl Channel for Mock {
        type Ticket = u64;
        fn read(self) -> Reply<Snapshot<u64>> {
            let (tx, rx) = channel();
            self.0.send(Event::Read(tx)).ok().unwrap();
            rx.recv().unwrap()
        }
        fn write(self, t: u64, c: Change) -> Reply<()> {
            let (tx, rx) = channel();
            self.0.send(Event::Write(t, c, tx)).ok().unwrap();
            rx.recv().unwrap()
        }
        fn check(self, t: u64, p: Policy) -> Reply<Pair> {
            let (tx, rx) = channel();
            self.0.send(Event::Check(t, p, tx)).ok().unwrap();
            rx.recv().unwrap()
        }
    }
    let old = fields(h).unwrap();
    let (tx, rx) = channel();
    let channel = Mock(tx);
    let worker = std::thread::spawn(move || {
        let mut policy = None;
        let mut phase = Phase::Empty;
        let mut seq = 0;
        let mut stale = true;
        while let Ok(event) = rx.recv_timeout(std::time::Duration::from_secs(5)) {
            match event {
                Event::Read(tx) => {
                    if seq == 3 {
                        tx.send(Err(Error::Unavailable)).ok().unwrap();
                        return;
                    }
                    tx.send(Ok(Snapshot {
                        token: seq,
                        owner: [7; 32],
                        revision: 4,
                        sequence: seq,
                        current: policy.is_some(),
                        confirmed: phase == Phase::Approved,
                        phase,
                        policy,
                    }))
                    .ok()
                    .unwrap();
                }
                Event::Write(t, c, tx) => {
                    assert_eq!(t, seq);
                    match c {
                        Change::Draft(p) => {
                            assert_eq!(seq, 0);
                            policy = Some(p);
                            phase = Phase::Draft;
                        }
                        Change::Approve(p) => {
                            assert_eq!(seq, 1);
                            assert!(policy == Some(p));
                            phase = Phase::Approved;
                        }
                        Change::Revoke => {
                            assert_eq!(seq, 2);
                            phase = Phase::Revoked;
                        }
                    }
                    seq += 1;
                    tx.send(Ok(())).unwrap();
                }
                Event::Check(t, p, tx) => {
                    assert_eq!(t, 2);
                    assert!(Some(p) == policy);
                    tx.send(if stale {
                        Err(Error::Conflict)
                    } else {
                        Ok((17, [7; 32]))
                    })
                    .unwrap();
                    stale = false;
                }
            }
        }
        panic!("no final review")
    });
    layout::select(h, 4);
    set(h, 108, "17");
    set(h, 114, "192.0.2.53");
    set(h, 115, "2001:db8::53");
    let run = |id, admin, yes| {
        EDITED.set(false);
        execute(h, id, channel.clone(), admin, |_, _| yes)
    };
    let view = |expected: &str| {
        EDITED.set(false);
        execute(h, 215, channel.clone(), false, |text, ask| {
            assert!(!ask);
            assert!(text.contains(expected));
            assert!(text.contains("Изоляция DNS не проверена"));
            false
        })
        .unwrap();
    };
    run(216, false, true).unwrap();
    view("Политика DNS · черновик");
    assert!(run(217, false, true).is_err());
    assert_eq!(run(219, false, true), Err(STALE));
    run(217, true, true).unwrap();
    view("подтверждена на момент чтения");
    set(h, 108, "18");
    let manual = fields(h).unwrap();
    assert_eq!(run(219, false, false), Err(CANCEL));
    assert_eq!(run(219, false, true), Err(STALE));
    assert_eq!(fields(h).unwrap(), manual);
    run(219, false, true).unwrap();
    assert_eq!(fields(h).unwrap()[8], "17");
    assert_eq!(fields(h).unwrap()[12], "07".repeat(32));
    layout::select(h, 4);
    run(218, false, true).unwrap();
    assert_eq!(run(215, false, true), Err(UNKNOWN_DNS));
    worker.join().unwrap();
    set(h, 108, &old[8]);
    set(h, 112, &old[12]);
}

/// A bound operation is always explicit. Never retry as a manual Draft.
pub(super) fn binding(
    h: HWND,
    d: Decision,
    p: &Profile,
    creating: bool,
) -> Result<Option<(api::Review, String)>> {
    let profile = p.clone();
    let mode = exchange(h, false, move || api::tcp_mode(&d)).map_err(
        |_| "Не удалось сверить режим TCP. Нужна совместимая служба. Команда не отправлена.",
    )?;
    match (mode, creating) {
        (api::TcpMode::Manual, true) => {
            return Err(
                "Профиль VGA2 сохранён. Переход на VGA3 для существующей записи недоступен.",
            );
        }
        (api::TcpMode::Manual, false) => return Ok(None),
        (api::TcpMode::Empty, false) => return Err(STALE),
        _ => {}
    }
    let review=exchange(h,false,move||{
        let r=api::review()?;
        let policy=r.policy().ok_or(Error::Conflict)?;
        let Policy::TunOnlyUdpTcp53{tunnel,..}=policy;
        if !r.current||r.owner!=d.owner ||r.revision!=d.revision || profile.tun!=tunnel || api::recheck(&r,policy)?!=(profile.dns_profile,profile.dns){
            return Err(Error::Conflict)
        }
        if !creating{api::check_tcp(&r,&d,&profile)?;}
        Ok(r)
    }).map_err(|_|"Сверка DNS и TCP не пройдена. Проверьте политику, TUN и привязку. Команда не отправлена.")?;
    let message = format!(
        "Связь с политикой DNS · запись {}\n{}",
        review.sequence(),
        describe(review.policy().ok_or(STALE)?)
    );
    Ok(Some((review, message)))
}
pub(super) fn bind(h: HWND, d: Decision) -> Result<&'static str> {
    let p = saved_profile(h, d.owner)?;
    let (review, info) = binding(h, d, &p, true)?.ok_or(STALE)?;
    let question = format!(
        "Передать связанный черновик TCP в службу?\n\n{info}\n{}\n\n{}\n\nVGA3 не читается старой службой. Возврат в ручной режим недоступен даже после отзыва. Подтверждение TCP потребуется заново.",
        summary(&p),
        status(&d)
    );
    if !dialog(h, &question, true) || EDITED.get() || CLOSING.get() {
        return Err(CANCEL);
    }
    if saved_profile(h, d.owner)? != p {
        return Err(STALE);
    }
    let next = submit_checked(h, &d, profile_status, move || {
        api::bind_tcp(&review, &d, &p)
    })
    .map_err(|e| {
        if e == explain(Error::Unsupported) {
            e
        } else {
            "Результат связанной записи неизвестен. Сверьте статус TCP и DNS. Не повторяйте запись."
        }
    })?;
    fresh_decision(&next, Ok(exchange(h, false, profile_status)?))?;
    Ok(
        "Связанный черновик записан. Администратор должен отдельно утвердить TCP. Защита не подтверждена.",
    )
}
