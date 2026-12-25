// SPDX-License-Identifier: GPL-3.0-only
//! Passive observations. Never produce authorizations from interface type or WFP presence.
use std::ptr::{null, null_mut};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, FWP_E_SUBLAYER_NOT_FOUND},
        NetworkManagement::{IpHelper::*, WindowsFilteringPlatform::*},
        Networking::WinSock::AF_UNSPEC,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

// Same GUID as the laboratory FilterEngine::new in kernel/driver/src/device.rs.
// Even an exact match cannot verify ownership, filter conditions or continuity.
const SUBLAYER: GUID = GUID::from_u128(0x61197bf4_ec4c_4905_a811_5aea07d78455);

#[derive(Clone, Copy, Debug, Default)]
pub struct Inventory {
    pub sublayer: Option<bool>,
    pub lab_deny_objects: Option<bool>,
    pub lab_deny_error: Option<u32>,
    pub virtual_up: Option<usize>,
    pub default_routes: Option<usize>,
    pub dns_adapters: Option<usize>,
}
impl Inventory {
    pub fn read() -> Self {
        let (lab_deny_objects, lab_deny_error) = crate::windows::barrier::observe();
        let mut value = Self {
            sublayer: lookup(),
            lab_deny_objects,
            lab_deny_error,
            ..Self::default()
        };
        if let Some((links, dns)) = interfaces() {
            value.virtual_up = Some(links.len());
            value.dns_adapters = Some(dns);
            value.default_routes = defaults(&links)
        }
        value
    }
    pub fn json(self) -> String {
        fn field<T: ToString>(v: Option<T>) -> String {
            v.map_or_else(|| "null".into(), |x| x.to_string())
        }
        format!(
            r#""wfp_sublayer":{},"lab_deny_objects":{},"lab_deny_error":{},"virtual_up":{},"virtual_default_routes":{},"dns_adapters":{}"#,
            field(self.sublayer),
            field(self.lab_deny_objects),
            field(self.lab_deny_error),
            field(self.virtual_up),
            field(self.default_routes),
            field(self.dns_adapters)
        )
    }
}
fn lookup() -> Option<bool> {
    // SAFETY: user mode. Local synchronous read by fixed key. Free the API-owned
    // output before closing the session. No mutation APIs or policy transactions.
    unsafe {
        let mut engine = 0;
        if FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), null(), &mut engine) != 0 {
            return None;
        }
        let mut layer = null_mut();
        let code = FwpmSubLayerGetByKey0(engine, &SUBLAYER, &mut layer);
        let found = !layer.is_null();
        if found {
            let mut mem = layer.cast();
            FwpmFreeMemory0(&mut mem)
        }
        FwpmEngineClose0(engine);
        if code == 0 && found {
            Some(true)
        } else if code == FWP_E_SUBLAYER_NOT_FOUND as u32 {
            Some(false)
        } else {
            None
        }
    }
}
fn interfaces() -> Option<(Vec<u64>, usize)> {
    let mut bytes = 16384u32;
    for _ in 0..3 {
        if !(1..=4_194_304).contains(&bytes) {
            return None;
        }
        let mut buf = vec![0u64; (bytes as usize).div_ceil(8)];
        let flags = GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_FRIENDLY_NAME;
        // SAFETY: Windows x64 user mode. u64 alignment suffices for IP_ADAPTER_ADDRESSES_LH.
        // Windows populates the linked list within the live buffer. Never dereference a DNS address.
        unsafe {
            let mut p = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            match GetAdaptersAddresses(AF_UNSPEC as u32, flags, null(), p, &mut bytes) {
                ERROR_BUFFER_OVERFLOW => continue,
                0 => {}
                _ => return None,
            }
            let mut links = vec![];
            let mut dns = 0;
            while let Some(row) = p.as_ref() {
                if row.OperStatus == 1 {
                    if matches!(row.IfType, IF_TYPE_PROP_VIRTUAL | IF_TYPE_TUNNEL)
                        && row.Luid.Value != 0
                    {
                        links.push(row.Luid.Value)
                    }
                    if !row.FirstDnsServerAddress.is_null() {
                        dns += 1
                    }
                }
                p = row.Next
            }
            return Some((links, dns));
        }
    }
    None
}
fn defaults(links: &[u64]) -> Option<usize> {
    // SAFETY: user mode. The API table is a variable-size allocation of NumEntries rows.
    // Copy only the count before releasing it with FreeMibTable.
    unsafe {
        let mut table = null_mut();
        if GetIpForwardTable2(AF_UNSPEC, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let count = rows
            .iter()
            .filter(|r| {
                r.DestinationPrefix.PrefixLength == 0
                    && r.ValidLifetime != 0
                    && links.contains(&r.InterfaceLuid.Value)
            })
            .count();
        FreeMibTable(table.cast());
        Some(count)
    }
}
#[test]
fn unavailable_is_not_absent() {
    let v = Inventory::default();
    assert!(v.json().contains("\"wfp_sublayer\":null"));
    assert!(v.json().contains("\"virtual_up\":null"));
    assert!(!v.json().contains("verified"));
}
