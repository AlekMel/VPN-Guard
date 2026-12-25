// SPDX-License-Identifier: GPL-3.0-only
//! Strict VGTC2 reader. A matching label says nothing about network permission.
use super::{TAGS, tcp_window::Window};
#[derive(PartialEq, Debug)]
pub(crate) enum Signal {
    Ignore,
    Arm,
    Final(&'static str),
    Abort,
}
pub(crate) struct Reader {
    token: [u8; 32],
    service: u32,
    carrier: u32,
    done: bool,
    armed: bool,
    read: bool,
}
impl Reader {
    pub(crate) fn new(token: [u8; 32], service: u32, carrier: u32) -> Self {
        Self {
            token,
            service,
            carrier,
            done: false,
            armed: false,
            read: false,
        }
    }
    pub(crate) fn accept(
        &mut self,
        window: &mut Window,
        data: &[u8],
        now: u64,
        live: bool,
    ) -> Signal {
        if !live || self.service == 0 || self.carrier == 0 {
            self.done = true;
            return Signal::Abort;
        }
        if data.get(..4) != Some(self.service.to_le_bytes().as_slice()) {
            return Signal::Ignore;
        }
        let Some(tail) = data[4..]
            .strip_prefix(b"VGTC2 ")
            .and_then(|b| b.strip_prefix(self.token.as_slice()))
        else {
            return Signal::Ignore;
        };
        if self.done {
            return Signal::Abort;
        }
        self.done = true;
        let Some(line) = tail
            .iter()
            .position(|&b| b == 0)
            .and_then(|n| std::str::from_utf8(&tail[..n]).ok())
        else {
            return Signal::Abort;
        };
        let Some(text) = line.strip_prefix(&format!(" {} ", self.carrier)) else {
            return Signal::Abort;
        };
        let mut fields = text.splitn(3, ' ');
        let (Some(kind), Some(a), Some(rest)) = (fields.next(), fields.next(), fields.next())
        else {
            return Signal::Abort;
        };
        let Ok(a) = a.parse::<u64>() else {
            return Signal::Abort;
        };
        if kind == "FINAL" {
            if !self.read || !window.final_at(a, now) {
                return Signal::Abort;
            }
            // Never forward arbitrary DBWIN text, or infer a WFP decision.
            let tag = rest.strip_prefix("VPN Guard: ").and_then(|s| {
                TAGS.iter()
                    .find_map(|&(msg, tag)| (s == msg).then_some(tag))
            });
            return match tag {
                Some(t @ ("NO_ALE" | "ALE_ONLY" | "PAIRED")) => Signal::Final(t),
                _ => Signal::Abort,
            };
        }
        let Ok(b) = rest.parse::<u64>() else {
            return Signal::Abort;
        };
        if b > now {
            return Signal::Abort;
        }
        match kind {
            "ARM" if !self.armed && window.record(kind, a, b) && window.fresh_at(now) => {
                self.armed = true;
                self.done = false;
                Signal::Arm
            }
            "READ" if self.armed && !self.read => {
                window.record(kind, a, b);
                if !window.final_at(b, now) {
                    return Signal::Abort;
                }
                self.read = true;
                self.done = false;
                Signal::Ignore
            }
            _ => Signal::Abort,
        }
    }
}
