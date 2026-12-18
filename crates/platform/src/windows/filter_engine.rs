//! The Windows Filtering Platform and the interface table, as `dns_block`
//! needs them.
//!
//! - **What is added** is added in a dynamic session, in one transaction, and
//!   may be changed by SYSTEM and Administrators only ([`SDDL`]).
//! - **What is read** is read in a session of its own, which adds nothing.
//! - **Tests** open a session on a GitHub-hosted runner only: a developer's
//!   computer may have the product, or another VPN, in use.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Com::CoCreateGuid;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

use super::dns_block::{
    Condition, Filter, Found, FoundFilter, FoundSublayer, Interface, Names, PROVIDER, SUBLAYER,
    SUBLAYER_WEIGHT, Session, System, Value,
};
use super::management::text;
use super::routes;
use super::security::{Descriptor, os_error, wide};
use crate::{Error, Result};

/// Who may change our objects: SYSTEM and Administrators, with every right
/// there is (`FWPM_GENERIC_ALL`). Without it Network Configuration Operators
/// could too.
///
/// No owner is named: Windows makes the caller the owner, SYSTEM for the
/// service, which the list already lets do everything. Naming SYSTEM would
/// refuse an administrator who is not SYSTEM, such as the tests.
const SDDL: &str = "D:P(A;;0xf07ff;;;SY)(A;;0xf07ff;;;BA)";
/// What our objects are called in Windows' own tools.
const NAME: &str = "UBC VPN DNS block";
/// How long a transaction waits for another program's, so a check never
/// takes much of the time between two of them.
const TRANSACTION_WAIT_MS: u32 = 5000;
/// How many objects are read at once.
const PAGE: u32 = 256;

/// Our provider's key, kept in the program in the form Windows takes, where
/// CI looks for it.
static PROVIDER_KEY: GUID = GUID::from_u128(PROVIDER);
/// Our sublayer's key, kept as [`PROVIDER_KEY`] is.
static SUBLAYER_KEY: GUID = GUID::from_u128(SUBLAYER);

/// The provider and sublayer objects are added under, and the sublayer's
/// weight.
struct Keys {
    provider: &'static GUID,
    sublayer: &'static GUID,
    weight: u16,
}

/// Ours.
static OURS: Keys = Keys {
    provider: &PROVIDER_KEY,
    sublayer: &SUBLAYER_KEY,
    weight: SUBLAYER_WEIGHT,
};

/// A pointer to `key` where Windows asks for one it may change. It reads it
/// only.
fn key_pointer(key: &'static GUID) -> *mut GUID {
    std::ptr::from_ref(key).cast_mut()
}

/// A GUID as a number, which can be compared.
pub(super) const fn number(guid: &GUID) -> u128 {
    let [a, b, c, d, e, f, g, h] = guid.data4;
    let tail = u64::from_be_bytes([a, b, c, d, e, f, g, h]);
    ((guid.data1 as u128) << 96)
        | ((guid.data2 as u128) << 80)
        | ((guid.data3 as u128) << 64)
        | tail as u128
}

/// The GUID at `guid`, if there is one.
fn optional(guid: *const GUID) -> Option<u128> {
    // SAFETY: the callers pass a pointer out of an object Windows returned,
    // which is null or points at a GUID in the same memory.
    unsafe { guid.as_ref() }.map(number)
}

/// The result of a filtering call. Looking for what is not there is
/// [`Error::NotFound`].
fn checked(code: u32) -> Result<()> {
    // The error keeps no code, so the tests' log shows it.
    #[cfg(test)]
    if code != 0 {
        eprintln!("FILTERING CALL FAILED: {code:#x}");
    }
    match code.cast_signed() {
        0 => Ok(()),
        FWP_E_ALREADY_EXISTS => Err(Error::AlreadyExists),
        FWP_E_FILTER_NOT_FOUND | FWP_E_PROVIDER_NOT_FOUND | FWP_E_SUBLAYER_NOT_FOUND => {
            Err(Error::NotFound)
        }
        _ => Err(os_error(code)),
    }
}

/// The result of a removal: what is gone already does not matter.
fn gone(code: u32) -> Result<()> {
    match checked(code) {
        Err(Error::NotFound) => Ok(()),
        other => other,
    }
}

/// Windows' own filtering platform and interfaces.
pub(super) struct Windows;

impl System for Windows {
    fn interfaces(&self) -> Result<Vec<Interface>> {
        let mut table: *mut MIB_IF_TABLE2 = null_mut();
        // SAFETY: the out pointer is valid.
        routes::checked(unsafe { GetIfTable2(&mut table) })?;
        // SAFETY: on success the table holds `NumEntries` initialised rows.
        let rows = unsafe {
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        };
        let interfaces = rows.iter().map(interface).collect();
        // SAFETY: the table came from the call above, is freed once, and
        // `rows` is not used after.
        unsafe { FreeMibTable(table.cast()) };
        Ok(interfaces)
    }

    fn luid(&self, name: &str) -> Result<u64> {
        routes::luid(name)
    }

    fn open(&self) -> Result<Box<dyn Session>> {
        let mut key = GUID::from_u128(0);
        // SAFETY: the out pointer is valid.
        let code = unsafe { CoCreateGuid(&mut key) };
        if code != 0 {
            return Err(os_error(code.cast_unsigned()));
        }
        let engine = Engine::open(Some(key))?;
        let key = number(&key);
        Ok(Box::new(OpenSession { engine, key }))
    }

    fn read(&self) -> Result<Found> {
        let engine = Engine::open(None)?;
        // Windows does not list sessions in a transaction. Ours can end
        // after, but takes its filters with it.
        let sessions = engine.sessions()?;
        engine.transaction(FWPM_TXN_READ_ONLY, || {
            let has_provider = engine.has_provider()?;
            let (sublayers, sublayer_names) = engine.sublayers()?.into_iter().unzip();
            let (filters, filter_names) = engine.filters()?.into_iter().unzip();
            Ok(Found {
                sessions,
                has_provider,
                sublayers,
                filters,
                names: Names {
                    sublayers: sublayer_names,
                    filters: filter_names,
                },
            })
        })
    }
}

/// `row` as the interface it describes.
fn interface(row: &MIB_IF_ROW2) -> Interface {
    /// `HardwareInterface`, `FilterInterface` and `ConnectorPresent`.
    const PHYSICAL: u8 = 0b111;
    Interface {
        luid: routes::value(&row.InterfaceLuid),
        kind: row.Type,
        medium: row.MediaType,
        physical_medium: row.PhysicalMediumType,
        tunnel_type: row.TunnelType,
        is_physical: row.InterfaceAndOperStatusFlags._bitfield & PHYSICAL != 0,
    }
}

/// A session's handle. Dropping it ends the session.
struct Engine(HANDLE);

// SAFETY: the handle is an RPC context, valid on any thread, and is used by
// one thread at a time: it is never shared, only moved.
unsafe impl Send for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed once. If that fails, Windows
        // ends the session with the process.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Engine {
    /// Opens a session: with `key` a dynamic one under it.
    fn open(key: Option<GUID>) -> Result<Self> {
        #[cfg(any(test, feature = "fake"))]
        if std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted") {
            return Err(Error::Unsupported);
        }
        let mut name = wide(NAME);
        // SAFETY: plain data for which all zeroes is valid.
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_mut_ptr();
        session.txnWaitTimeoutInMSec = TRANSACTION_WAIT_MS;
        if let Some(key) = key {
            session.sessionKey = key;
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
        let mut engine = null_mut();
        // SAFETY: a null server means this machine, a null identity the
        // process's own; the session and its name outlive the call, and the
        // out pointer is valid.
        checked(unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine)
        })?;
        Ok(Self(engine))
    }

    /// Runs `work` in one transaction, which an error takes back.
    fn transaction<T>(&self, flags: u32, work: impl FnOnce() -> Result<T>) -> Result<T> {
        // SAFETY: the session is open.
        checked(unsafe { FwpmTransactionBegin0(self.0, flags) })?;
        // SAFETY: as above.
        let commit = || checked(unsafe { FwpmTransactionCommit0(self.0) });
        let done = work().and_then(|done| commit().map(|()| done));
        if done.is_err() {
            // The first error is the one to report. One here ends with the
            // session, which ends the transaction too.
            // SAFETY: as above.
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        done
    }

    fn has_provider(&self) -> Result<bool> {
        let mut provider: *mut FWPM_PROVIDER0 = null_mut();
        // SAFETY: the session is open, the key outlives the call, and the
        // out pointer is valid.
        let code = unsafe { FwpmProviderGetByKey0(self.0, &PROVIDER_KEY, &mut provider) };
        match checked(code) {
            Err(Error::NotFound) => return Ok(false),
            other => other?,
        }
        free(provider);
        Ok(true)
    }

    fn sessions(&self) -> Result<Vec<u128>> {
        let mut list = null_mut();
        // SAFETY: the session is open, a null template asks for all, and the
        // out pointer is valid.
        checked(unsafe { FwpmSessionCreateEnumHandle0(self.0, null(), &mut list) })?;
        let pages = Pages {
            engine: self,
            list,
            next: FwpmSessionEnum0,
            end: FwpmSessionDestroyEnumHandle0,
        };
        pages.read(|session: &FWPM_SESSION0| number(&session.sessionKey))
    }

    /// Every sublayer, each with its key and display name.
    fn sublayers(&self) -> Result<Vec<(FoundSublayer, (u128, String))>> {
        let mut list = null_mut();
        // SAFETY: as in `sessions`.
        checked(unsafe { FwpmSubLayerCreateEnumHandle0(self.0, null(), &mut list) })?;
        let pages = Pages {
            engine: self,
            list,
            next: FwpmSubLayerEnum0,
            end: FwpmSubLayerDestroyEnumHandle0,
        };
        pages.read(|one: &FWPM_SUBLAYER0| {
            let key = number(&one.subLayerKey);
            let found = FoundSublayer {
                key,
                provider: optional(one.providerKey),
                weight: one.weight,
            };
            (found, (key, name_of(&one.displayData)))
        })
    }

    /// Every filter, each with its id and display name.
    fn filters(&self) -> Result<Vec<(FoundFilter, (u64, String))>> {
        let mut list = null_mut();
        // SAFETY: as in `sessions`.
        checked(unsafe { FwpmFilterCreateEnumHandle0(self.0, null(), &mut list) })?;
        let pages = Pages {
            engine: self,
            list,
            next: FwpmFilterEnum0,
            end: FwpmFilterDestroyEnumHandle0,
        };
        pages.read(|one: &FWPM_FILTER0| {
            let found = FoundFilter {
                id: one.filterId,
                provider: optional(one.providerKey),
                sublayer: number(&one.subLayerKey),
                filter: filter_of(one),
            };
            (found, (one.filterId, name_of(&one.displayData)))
        })
    }

    /// Removes our filters, then what they refer to.
    fn take_away(&self, filters: &[u64]) -> Result<()> {
        for id in filters {
            // SAFETY: the session is open.
            gone(unsafe { FwpmFilterDeleteById0(self.0, *id) })?;
        }
        // SAFETY: the session is open and the key outlives the call.
        gone(unsafe { FwpmSubLayerDeleteByKey0(self.0, &SUBLAYER_KEY) })?;
        // SAFETY: as above.
        gone(unsafe { FwpmProviderDeleteByKey0(self.0, &PROVIDER_KEY) })
    }

    fn add_provider(&self, keys: &Keys, descriptor: &Descriptor) -> Result<()> {
        let mut name = wide(NAME);
        // SAFETY: plain data for which all zeroes is valid.
        let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        provider.providerKey = *keys.provider;
        provider.displayData.name = name.as_mut_ptr();
        // SAFETY: the session is open; the provider, what it points to and
        // the descriptor outlive the call.
        checked(unsafe { FwpmProviderAdd0(self.0, &provider, descriptor.as_ptr()) })
    }

    fn add_sublayer(&self, keys: &Keys, descriptor: &Descriptor) -> Result<()> {
        let mut name = wide(NAME);
        // SAFETY: plain data for which all zeroes is valid.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = *keys.sublayer;
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.providerKey = key_pointer(keys.provider);
        sublayer.weight = keys.weight;
        // SAFETY: the session is open; the sublayer, what it points to and
        // the descriptor outlive the call.
        checked(unsafe { FwpmSubLayerAdd0(self.0, &sublayer, descriptor.as_ptr()) })
    }

    /// Adds `filter` and answers its id.
    fn add_filter(&self, keys: &Keys, filter: &Filter, descriptor: &Descriptor) -> Result<u64> {
        let mut name = wide(NAME);
        // The numbers that conditions point to. It is not changed again, so
        // they stay where they are.
        let mut longs: Vec<u64> = filter
            .conditions
            .iter()
            .map(|one| long(one.value))
            .collect();
        let conditions = filter.conditions.iter().zip(&mut longs);
        let conditions = conditions.map(|(one, long)| raw_condition(one, long));
        let mut conditions = conditions.collect::<Result<Vec<_>>>()?;
        // SAFETY: plain data for which all zeroes is valid.
        let mut raw: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        raw.displayData.name = name.as_mut_ptr();
        raw.flags = filter.flags;
        raw.providerKey = key_pointer(keys.provider);
        raw.layerKey = GUID::from_u128(filter.layer);
        raw.subLayerKey = *keys.sublayer;
        raw.weight.r#type = FWP_UINT8;
        raw.weight.Anonymous.uint8 = filter.weight.ok_or(Error::InvalidInput)?;
        raw.numFilterConditions = conditions.len() as u32;
        raw.filterCondition = conditions.as_mut_ptr();
        raw.action.r#type = filter.action;
        let mut id = 0;
        // SAFETY: the session is open; the filter, what it points to and the
        // descriptor outlive the call, and the out pointer is valid.
        checked(unsafe { FwpmFilterAdd0(self.0, &raw, descriptor.as_ptr(), &mut id) })?;
        Ok(id)
    }
}

/// Our session, under its key.
struct OpenSession {
    engine: Engine,
    key: u128,
}

impl Session for OpenSession {
    fn key(&self) -> u128 {
        self.key
    }

    fn replace(&mut self, old: &[u64], filters: &[Filter]) -> Result<Vec<u64>> {
        let descriptor = Descriptor::parse(SDDL)?;
        let engine = &self.engine;
        engine.transaction(0, || {
            engine.take_away(old)?;
            engine.add_provider(&OURS, &descriptor)?;
            engine.add_sublayer(&OURS, &descriptor)?;
            let add = |filter| engine.add_filter(&OURS, filter, &descriptor);
            filters.iter().map(add).collect()
        })
    }

    fn remove(&mut self, old: &[u64]) -> Result<()> {
        let engine = &self.engine;
        engine.transaction(0, || engine.take_away(old))
    }
}

/// Objects of somebody else's, in a dynamic session of theirs: they go when
/// it is dropped.
#[cfg(test)]
pub(super) struct Others {
    _session: Engine,
    /// The id of their filter.
    pub(super) filter: u64,
}

/// A neighbour's provider and sublayer, lighter than ours.
#[cfg(test)]
static NEIGHBOUR: Keys = Keys {
    provider: &NEIGHBOUR_PROVIDER,
    sublayer: &NEIGHBOUR_SUBLAYER,
    weight: 0x100,
};
#[cfg(test)]
static NEIGHBOUR_PROVIDER: GUID = GUID::from_u128(0xd3c2b1a0_9f8e_4d7c_b6a5_948372615e0b);
#[cfg(test)]
pub(super) static NEIGHBOUR_SUBLAYER: GUID =
    GUID::from_u128(0xd3c2b1a0_9f8e_4d7c_b6a5_948372615e0c);

#[cfg(test)]
impl Others {
    /// A permit for remote port 9 only, which lets no DNS out.
    fn harmless() -> Filter {
        Filter {
            layer: number(&FWPM_LAYER_OUTBOUND_TRANSPORT_V4),
            action: FWP_ACTION_PERMIT,
            flags: 0,
            weight: Some(0),
            conditions: vec![Condition {
                field: number(&FWPM_CONDITION_IP_REMOTE_PORT),
                matching: FWP_MATCH_EQUAL,
                value: Value::U16(9),
            }],
        }
    }

    /// Adds, in a session of their own, a filter under our identifiers, and
    /// our provider and sublayer too unless they are `beside` ours.
    pub(super) fn under_ours(beside: bool) -> Result<Self> {
        Self::add(&OURS, !beside)
    }

    /// Adds a neighbour's provider, sublayer and filter.
    pub(super) fn neighbour() -> Result<Self> {
        Self::add(&NEIGHBOUR, true)
    }

    fn add(keys: &Keys, with_sublayer: bool) -> Result<Self> {
        let mut key = GUID::from_u128(0);
        // SAFETY: the out pointer is valid.
        let code = unsafe { CoCreateGuid(&mut key) };
        if code != 0 {
            return Err(os_error(code.cast_unsigned()));
        }
        let engine = Engine::open(Some(key))?;
        let descriptor = Descriptor::parse(SDDL)?;
        let filter = engine.transaction(0, || {
            if with_sublayer {
                engine.add_provider(keys, &descriptor)?;
                engine.add_sublayer(keys, &descriptor)?;
            }
            engine.add_filter(keys, &Self::harmless(), &descriptor)
        })?;
        Ok(Self {
            _session: engine,
            filter,
        })
    }

    /// Deletes the filter `id`, whoever's it is, as somebody else.
    pub(super) fn delete(id: u64) -> Result<()> {
        let engine = Engine::open(None)?;
        // SAFETY: the session is open.
        checked(unsafe { FwpmFilterDeleteById0(engine.0, id) })
    }
}

/// Frees what Windows returned.
fn free<T>(mut memory: *mut T) {
    let memory: *mut *mut T = &mut memory;
    // SAFETY: the callers pass what a filtering call returned, once, and do
    // not use it again. Null is accepted.
    unsafe { FwpmFreeMemory0(memory.cast::<*mut c_void>()) };
}

type Next<T> = unsafe extern "system" fn(HANDLE, HANDLE, u32, *mut *mut *mut T, *mut u32) -> u32;
type End = unsafe extern "system" fn(HANDLE, HANDLE) -> u32;

/// A list of objects that Windows returns in pages. Dropping it ends it.
struct Pages<'a, T> {
    engine: &'a Engine,
    list: HANDLE,
    next: Next<T>,
    end: End,
}

impl<T> Drop for Pages<'_, T> {
    fn drop(&mut self) {
        // SAFETY: the list is open in this session and ended once.
        unsafe { (self.end)(self.engine.0, self.list) };
    }
}

impl<T> Pages<'_, T> {
    /// Reads them all.
    fn read<U>(&self, one: impl Fn(&T) -> U) -> Result<Vec<U>> {
        let mut all = Vec::new();
        loop {
            let mut page: *mut *mut T = null_mut();
            let mut count = 0;
            // SAFETY: the session and the list are open, and the out
            // pointers valid.
            checked(unsafe { (self.next)(self.engine.0, self.list, PAGE, &mut page, &mut count) })?;
            for index in 0..count as usize {
                // SAFETY: on success the page holds `count` pointers to
                // objects, all in the memory freed below.
                all.push(one(unsafe { &**page.add(index) }));
            }
            free(page);
            if count < PAGE {
                return Ok(all);
            }
        }
    }
}

/// The number a condition points to, or zero for one that holds its value.
fn long(value: Value) -> u64 {
    match value {
        Value::U64(long) => long,
        _ => 0,
    }
}

/// `condition` as Windows takes it. The answer may point to `long`.
fn raw_condition(condition: &Condition, long: &mut u64) -> Result<FWPM_FILTER_CONDITION0> {
    // SAFETY: plain data for which all zeroes is valid.
    let mut raw: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    raw.fieldKey = GUID::from_u128(condition.field);
    raw.matchType = condition.matching;
    let value = &mut raw.conditionValue;
    match condition.value {
        Value::U8(byte) => {
            value.r#type = FWP_UINT8;
            value.Anonymous.uint8 = byte;
        }
        Value::U16(short) => {
            value.r#type = FWP_UINT16;
            value.Anonymous.uint16 = short;
        }
        Value::U32(int) => {
            value.r#type = FWP_UINT32;
            value.Anonymous.uint32 = int;
        }
        Value::U64(_) => {
            value.r#type = FWP_UINT64;
            value.Anonymous.uint64 = long;
        }
        Value::Ports(..) | Value::Other => return Err(Error::InvalidInput),
    }
    Ok(raw)
}

/// A filter that Windows returned.
fn filter_of(raw: &FWPM_FILTER0) -> Filter {
    let conditions = match raw.numFilterConditions {
        0 => &[],
        // SAFETY: a filter points to as many conditions as it says, in the
        // memory it is in itself.
        count => unsafe { std::slice::from_raw_parts(raw.filterCondition, count as usize) },
    };
    let conditions = conditions.iter().map(|one| Condition {
        field: number(&one.fieldKey),
        matching: one.matchType,
        value: value_of(&one.conditionValue),
    });
    Filter {
        layer: number(&raw.layerKey),
        action: raw.action.r#type,
        flags: raw.flags,
        weight: match raw.weight.r#type {
            // SAFETY: the type says it is the member in use.
            FWP_UINT8 => Some(unsafe { raw.weight.Anonymous.uint8 }),
            _ => None,
        },
        conditions: conditions.collect(),
    }
}

/// The display name of an object Windows returned, for the log only.
fn name_of(data: &FWPM_DISPLAY_DATA0) -> String {
    // SAFETY: the name is null or a NUL-terminated string in the memory the
    // object is in, which outlives the call.
    unsafe { text(data.name) }
}

/// A condition's value that Windows returned.
fn value_of(raw: &FWP_CONDITION_VALUE0) -> Value {
    let value = &raw.Anonymous;
    // SAFETY: the type says which member is in use, and a pointer is to a
    // value in the memory the filter is in.
    unsafe {
        match raw.r#type {
            FWP_UINT8 => Value::U8(value.uint8),
            FWP_UINT16 => Value::U16(value.uint16),
            FWP_UINT32 => Value::U32(value.uint32),
            FWP_UINT64 => value
                .uint64
                .as_ref()
                .map_or(Value::Other, |one| Value::U64(*one)),
            FWP_RANGE_TYPE => value.rangeValue.as_ref().map_or(Value::Other, ports_of),
            _ => Value::Other,
        }
    }
}

/// A range that Windows returned, if it is one of ports.
fn ports_of(range: &FWP_RANGE0) -> Value {
    if range.valueLow.r#type != FWP_UINT16 || range.valueHigh.r#type != FWP_UINT16 {
        return Value::Other;
    }
    // SAFETY: the types say they are the members in use.
    unsafe {
        Value::Ports(
            range.valueLow.Anonymous.uint16,
            range.valueHigh.Anonymous.uint16,
        )
    }
}
