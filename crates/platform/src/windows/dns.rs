//! Split DNS on Windows: name resolution policy (NRPT) rules in the DNS
//! client's own registry key, under identifiers that are this product's.
//!
//! - **Ours** are the keys named in [`RULES`], and no others. Setting writes
//!   them and deletes the ones not needed; clearing deletes them all. A rule
//!   holds at most [`PER_RULE`] domains, so a long list takes several.
//! - **Refused** when a group-policy table of rules exists, even an empty
//!   one: Windows then ignores every local rule, so setting ours would look
//!   applied and do nothing.
//! - **Read back** exactly, together with a check that no group-policy table
//!   and no rule of anyone else's names our domains. Windows offers no
//!   documented way to see which rules its resolver took in, so a match
//!   answers [`Verified::Unobservable`], as the contract asks; the CI test with a
//!   DNS server of its own shows the effect.
//! - **Survives** a crash, being in the registry; the service's start-up
//!   clear removes it. A restart of the machine removes it too: the keys
//!   are volatile, so a rule never outlasts the machine's session even when
//!   the service does not run again.
//! - **Full mode** adds one more rule of ours, under [`CATCH_ALL`], for the
//!   namespace `.`: every name not under a split domain goes to its
//!   resolvers. Another program's rule for `.` is reported, and not fought;
//!   it takes none of the split names, which are more specific.
//! - **The DNS block** of full mode is in `dns_block`. What it does not see is
//!   a lookup over HTTPS, which Windows makes only to a server it knows, so
//!   [`Dns::dns_block_possible`] reads whether a rule of somebody else's asks
//!   one outside the tunnel (`dns_https`).
//! - **Tests** use identifiers of their own (`TEST_RULES`, `TEST_CATCH_ALL`),
//!   so no test can touch the rules of a product in use on the same machine.

use std::net::{IpAddr, Ipv4Addr};
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_REGISTRY_KEY};
use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, REG_DWORD, REG_MULTI_SZ,
    REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW,
    RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};

use super::dns_block::{Block, System};
use super::security::{Descriptor, os_error, sid_text, wide};
use super::{dns_https, filter_engine, hyperv_firewall, hyperv_rules, routes};
use crate::{Dns, DnsBlock, Error, PhysicalNetwork, Result, SplitDns, Verified, lock};

/// Where the DNS client reads local rules.
pub(super) const LOCAL: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// Where group policy puts rules, which replace local ones.
pub(super) const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
/// This product's rules. Never change them: a later version must find an
/// earlier one's rules to remove them.
#[cfg_attr(all(feature = "fake", not(test)), allow(dead_code))]
const PRODUCT_RULES: [&str; 6] = [
    "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B01}",
    "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B02}",
    "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B03}",
    "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B04}",
    "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B05}",
    "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B06}",
];
/// The rules tests use instead, so that no test, even one run elevated on a
/// machine where the product is in use, can change or delete the product's.
/// They are chosen in this crate's tests and whenever the `fake` feature is
/// on, which every other crate's tests enable and a release build never
/// does. CI checks that the programs that ship contain none of them.
#[cfg(any(test, feature = "fake"))]
const TEST_RULES: [&str; 6] = [
    "{D3C2B1A0-9F8E-4D7C-B6A5-948372615E01}",
    "{D3C2B1A0-9F8E-4D7C-B6A5-948372615E02}",
    "{D3C2B1A0-9F8E-4D7C-B6A5-948372615E03}",
    "{D3C2B1A0-9F8E-4D7C-B6A5-948372615E04}",
    "{D3C2B1A0-9F8E-4D7C-B6A5-948372615E05}",
    "{D3C2B1A0-9F8E-4D7C-B6A5-948372615E06}",
];
/// The rules this build reads, writes and deletes.
#[cfg(not(any(test, feature = "fake")))]
const RULES: [&str; 6] = PRODUCT_RULES;
#[cfg(any(test, feature = "fake"))]
pub(super) const RULES: [&str; 6] = TEST_RULES;
/// This product's catch-all rule, for the namespace `.`, set in full mode.
/// Never change it, like [`PRODUCT_RULES`].
#[cfg_attr(all(feature = "fake", not(test)), allow(dead_code))]
const PRODUCT_CATCH_ALL: &str = "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B07}";
/// The catch-all tests use instead, chosen as `TEST_RULES` is.
#[cfg(any(test, feature = "fake"))]
const TEST_CATCH_ALL: &str = "{D3C2B1A0-9F8E-4D7C-B6A5-948372615E07}";
/// The catch-all this build reads, writes and deletes.
#[cfg(not(any(test, feature = "fake")))]
const CATCH_ALL: &str = PRODUCT_CATCH_ALL;
#[cfg(any(test, feature = "fake"))]
pub(super) const CATCH_ALL: &str = TEST_CATCH_ALL;
/// The most domains one rule holds.
pub(super) const PER_RULE: usize = 50;
/// "Use the given DNS servers for these names."
const OVERRIDE_SERVERS: u32 = 0x8;

/// An open registry key. Dropping it closes it.
pub(super) struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key is open and owned by this value alone.
        unsafe { RegCloseKey(self.0) };
    }
}

fn checked(code: u32) -> Result<()> {
    match code {
        0 => Ok(()),
        ERROR_FILE_NOT_FOUND => Err(Error::NotFound),
        code => Err(os_error(code)),
    }
}

pub(super) fn open(path: &str, access: u32) -> Result<Option<Key>> {
    let name = wide(path);
    let mut key = null_mut();
    // SAFETY: the name is NUL-terminated and the out pointer valid.
    match checked(unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, name.as_ptr(), 0, access, &mut key) })
    {
        Ok(()) => Ok(Some(Key(key))),
        Err(Error::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The names of the subkeys of `key`.
fn subkeys(key: &Key) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for index in 0.. {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        // SAFETY: the key is open, the buffer is writable for `len` units,
        // and the optional out pointers are null.
        let code = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                name.as_mut_ptr(),
                &mut len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if code == ERROR_NO_MORE_ITEMS {
            break;
        }
        checked(code)?;
        names.push(String::from_utf16_lossy(&name[..len as usize]));
    }
    Ok(names)
}

/// A value's raw bytes, or `None` when it is missing.
pub(super) fn value(key: &Key, name: &str) -> Result<Option<(u32, Vec<u8>)>> {
    let name = wide(name);
    let (mut kind, mut size) = (0, 0);
    // SAFETY: the key is open and the name NUL-terminated; a null buffer
    // asks only for the size.
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            null_mut(),
            &mut kind,
            null_mut(),
            &mut size,
        )
    };
    match checked(code) {
        Err(Error::NotFound) => return Ok(None),
        other => other?,
    }
    let mut data = vec![0u8; size as usize];
    // SAFETY: the buffer is writable for `size` bytes, which the call is told.
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            null_mut(),
            &mut kind,
            data.as_mut_ptr(),
            &mut size,
        )
    };
    checked(code)?;
    data.truncate(size as usize);
    Ok(Some((kind, data)))
}

fn units(bytes: &[u8]) -> Vec<u16> {
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect()
}

/// The strings of a REG_MULTI_SZ or REG_SZ value.
pub(super) fn strings(bytes: &[u8]) -> Vec<String> {
    let units = units(bytes);
    let parts = units
        .split(|unit| *unit == 0)
        .filter(|part| !part.is_empty());
    parts.map(String::from_utf16_lossy).collect()
}

/// One rule as the registry holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Rule {
    /// Each with a leading dot, as the DNS client expects.
    pub(super) names: Vec<String>,
    pub(super) servers: String,
}

/// The rules `dns` takes: its domains in groups of [`PER_RULE`], each
/// pointing at all the resolvers.
pub(super) fn rules(dns: &SplitDns) -> Result<Vec<Rule>> {
    if dns.domains.is_empty() || dns.resolvers.is_empty() {
        return Err(Error::InvalidInput);
    }
    if dns.domains.len() > RULES.len() * PER_RULE {
        return Err(Error::InvalidInput);
    }
    let servers = dns
        .resolvers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(";");
    let chunks = dns.domains.chunks(PER_RULE);
    let rules = chunks.map(|chunk| Rule {
        names: chunk.iter().map(|domain| format!(".{domain}")).collect(),
        servers: servers.clone(),
    });
    Ok(rules.collect())
}

fn set_value(key: &Key, name: &str, kind: u32, data: &[u8]) -> Result<()> {
    let name = wide(name);
    let len = u32::try_from(data.len()).map_err(|_| Error::InvalidInput)?;
    // SAFETY: the key is open, the name NUL-terminated, and the data
    // readable for `len` bytes.
    checked(unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, kind, data.as_ptr(), len) })
}

fn utf16_bytes(units: impl IntoIterator<Item = u16>) -> Vec<u8> {
    units.into_iter().flat_map(u16::to_le_bytes).collect()
}

/// Writes one of our rules into a key made afresh, owned by Administrators:
/// a key somebody else made first, and so owns, is deleted, not reused.
///
/// The key is volatile, so a restart of the machine removes it even if the
/// service never runs again. The folder it goes in is made first, and not
/// volatile: Windows would otherwise make it volatile with our key, and
/// nobody could add a lasting rule of their own until the next restart.
fn write_rule(id: &str, rule: &Rule) -> Result<()> {
    delete_rule(id)?;
    create(LOCAL, REG_OPTION_NON_VOLATILE, KEY_READ, null())?;
    write_rule_at(LOCAL, id, rule, Some("O:BA"), Lifetime::UntilRestart)
}

/// How long a rule's key lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Lifetime {
    /// Until it is deleted: how tests play other programs' rules.
    #[cfg_attr(not(test), allow(dead_code))]
    Lasting,
    /// Until it is deleted or the machine restarts.
    UntilRestart,
}

/// Opens the key at `path`, making it and any missing keys above it with
/// `options` and `attributes` (which may be null).
fn create(
    path: &str,
    options: u32,
    access: u32,
    attributes: *const SECURITY_ATTRIBUTES,
) -> Result<Key> {
    let path = wide(path);
    let mut key = null_mut();
    // SAFETY: the path is NUL-terminated; the security attributes, with the
    // descriptor they point to, outlive the call or are null; the class and
    // disposition may be null; the out pointer is valid.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            null_mut(),
            options,
            access,
            attributes,
            &mut key,
            null_mut(),
        )
    };
    checked(code)?;
    Ok(Key(key))
}

/// Writes a rule under `base`, which tests also use to play group policy
/// and other programs. `owner`, as SDDL, sets the owner of a key it makes.
pub(super) fn write_rule_at(
    base: &str,
    id: &str,
    rule: &Rule,
    owner: Option<&str>,
    lifetime: Lifetime,
) -> Result<()> {
    let descriptor = owner.map(Descriptor::parse).transpose()?;
    let attributes = descriptor.as_ref().map(|descriptor| SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    });
    let attributes = attributes
        .as_ref()
        .map_or(null(), |attributes| attributes as *const _);
    let options = match lifetime {
        Lifetime::Lasting => REG_OPTION_NON_VOLATILE,
        Lifetime::UntilRestart => REG_OPTION_VOLATILE,
    };
    let key = create(
        &format!(r"{base}\{id}"),
        options,
        KEY_ALL_ACCESS,
        attributes,
    )?;
    let names = rule
        .names
        .iter()
        .flat_map(|name| name.encode_utf16().chain([0]))
        .chain([0]);
    set_value(&key, "Version", REG_DWORD, &1u32.to_le_bytes())?;
    set_value(
        &key,
        "ConfigOptions",
        REG_DWORD,
        &OVERRIDE_SERVERS.to_le_bytes(),
    )?;
    set_value(&key, "Name", REG_MULTI_SZ, &utf16_bytes(names))?;
    let servers = rule.servers.encode_utf16().chain([0]);
    set_value(&key, "GenericDNSServers", REG_SZ, &utf16_bytes(servers))
}

fn read_rule(id: &str) -> Result<Option<Rule>> {
    read_rule_at(LOCAL, id)
}

/// The rule `id` under `base`, if it is there and says what ours say.
pub(super) fn read_rule_at(base: &str, id: &str) -> Result<Option<Rule>> {
    let Some(key) = open(&format!(r"{base}\{id}"), KEY_READ)? else {
        return Ok(None);
    };
    let dword = |name| -> Result<Option<u32>> {
        Ok(match value(&key, name)? {
            Some((REG_DWORD, data)) if data.len() == 4 => {
                Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
            }
            _ => None,
        })
    };
    let names = match value(&key, "Name")? {
        Some((REG_MULTI_SZ, data)) => strings(&data),
        _ => return Ok(None),
    };
    let servers = match value(&key, "GenericDNSServers")? {
        Some((REG_SZ, data)) => strings(&data).concat(),
        _ => return Ok(None),
    };
    // A rule of ours that says anything else is not the rule we wrote.
    if dword("Version")? != Some(1) || dword("ConfigOptions")? != Some(OVERRIDE_SERVERS) {
        return Ok(None);
    }
    Ok(Some(Rule { names, servers }))
}

fn delete_rule(id: &str) -> Result<()> {
    delete_rule_at(LOCAL, id)
}

/// Deletes the rule `id` under `base`, if it is there.
pub(super) fn delete_rule_at(base: &str, id: &str) -> Result<()> {
    let path = wide(&format!(r"{base}\{id}"));
    // SAFETY: the path is NUL-terminated.
    match checked(unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, path.as_ptr()) }) {
        Ok(()) | Err(Error::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Whether group policy has a table of name resolution rules, which
/// replaces the local ones. An empty table does too: while it exists,
/// Windows takes in no local rule at all (seen on CI).
pub(super) fn policy_rules_exist() -> Result<bool> {
    Ok(open(POLICY, KEY_READ)?.is_some())
}

/// Deletes the key at `path` if it has no subkeys, for tests to remove a
/// table they made.
#[cfg(test)]
pub(super) fn delete_if_empty(path: &str) -> Result<()> {
    let Some(key) = open(path, KEY_READ)? else {
        return Ok(());
    };
    if !subkeys(&key)?.is_empty() {
        return Ok(());
    }
    drop(key);
    let name = wide(path);
    // SAFETY: the path is NUL-terminated.
    let code = unsafe {
        windows_sys::Win32::System::Registry::RegDeleteKeyW(HKEY_LOCAL_MACHINE, name.as_ptr())
    };
    match checked(code) {
        Ok(()) | Err(Error::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

/// SYSTEM and Administrators: the only owners our keys may have.
const TRUSTED: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// Whether a rule for `name` would take lookups away from our resolvers
/// for any of `domains`. The DNS client uses the most specific rule, so a
/// rule for one of our domains, or for any name under one, does. A name
/// that is not plain ASCII is counted as taking ours: this check does not
/// convert it to the ASCII form the resolver compares.
pub(super) fn takes_ours(name: &str, domains: &[String]) -> bool {
    if !name.is_ascii() {
        return true;
    }
    let name = name.trim_matches('.').to_ascii_lowercase();
    domains.iter().any(|domain| {
        let domain = domain.trim_matches('.').to_ascii_lowercase();
        name == domain || name.ends_with(&format!(".{domain}"))
    })
}

/// The SID that owns `key`.
fn owner(key: &Key) -> Result<String> {
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: the key is open with READ_CONTROL (part of KEY_READ); the two
    // out pointers asked for are valid and the others may be null.
    let status = unsafe {
        GetSecurityInfo(
            key.0 as HANDLE,
            SE_REGISTRY_KEY,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(os_error(status));
    }
    let sid = sid_text(owner);
    // SAFETY: the API allocated the descriptor for the caller to free; the
    // owner pointed into it and is not used after this.
    unsafe { LocalFree(descriptor) };
    sid
}

/// Windows' DNS client, and the block of DNS outside the tunnel.
pub(crate) struct WinDns<S = filter_engine::Windows> {
    block: Block<S>,
    /// Why the last check of the block did not answer yes, until it is
    /// taken for the log. One slot is enough: the service checks from one
    /// worker thread, one check at a time.
    miss: Mutex<Option<String>>,
}

impl WinDns {
    /// Opens and changes nothing.
    pub(crate) fn new() -> Self {
        let block = Block::new(filter_engine::Windows);
        let miss = Mutex::new(None);
        Self { block, miss }
    }
}

impl<S: System> WinDns<S> {
    /// One whose block reads interfaces from `system`, as a test shows
    /// them.
    #[cfg(test)]
    pub(super) fn with(system: S) -> Self {
        let block = Block::new(system);
        let miss = Mutex::new(None);
        Self { block, miss }
    }

    /// The addresses forwarded DNS must not reach while the block for
    /// `tunnel` is in effect.
    fn forwarded_remote(&self, tunnel: &str) -> Result<Vec<String>> {
        let interfaces = self.block.system().interfaces()?;
        let tunnels = interfaces.iter().filter(|one| one.is_layer3_tunnel());
        let mut free: Vec<u64> = tunnels.map(|one| one.luid).collect();
        free.push(self.block.system().luid(tunnel)?);
        let host = routes::host_addresses()?;
        Ok(hyperv_rules::blocked(&routes::networks()?, &free, &host))
    }

    /// Writes the Hyper-V rules for `tunnel`, where Windows has them. When
    /// `if_changed`, rules already in effect are left as they are.
    fn forward(&self, tunnel: &str, if_changed: bool) -> Result<()> {
        let Some(seen) = hyperv_firewall::read()? else {
            return Ok(());
        };
        let remote = self.forwarded_remote(tunnel)?;
        let wanted = hyperv_firewall::wanted(&seen, &remote);
        let verdict = hyperv_rules::judge(&seen, &wanted);
        if if_changed && verdict == hyperv_rules::Verdict::InEffect {
            return Ok(());
        }
        hyperv_firewall::replace(&remote)
    }

    /// What [`Dns::dns_block_matches`] answers, and why for anything but
    /// [`Verified::Yes`]: this machine's block first, then forwarded DNS.
    fn judge(&self, tunnel: &str) -> (Verified, Option<String>) {
        match self.block.judge(tunnel) {
            (Verified::Yes, _) => {}
            (other, miss) => return (other, miss.map(|miss| miss.to_string())),
        }
        let forwarded = || -> Result<hyperv_rules::Verdict> {
            let Some(seen) = hyperv_firewall::read()? else {
                return Ok(hyperv_rules::Verdict::InEffect);
            };
            let remote = self.forwarded_remote(tunnel)?;
            let wanted = hyperv_firewall::wanted(&seen, &remote);
            Ok(hyperv_rules::judge(&seen, &wanted))
        };
        forwarded_answer(forwarded())
    }
}

/// What the check of forwarded DNS answers, from `forwarded`, the verdict
/// on the Hyper-V firewall's rules, and why for anything but
/// [`Verified::Yes`].
pub(super) fn forwarded_answer(
    forwarded: Result<hyperv_rules::Verdict>,
) -> (Verified, Option<String>) {
    let why = |what: &str| Some(format!("forwarded DNS: {what}"));
    match forwarded {
        Ok(hyperv_rules::Verdict::InEffect) => (Verified::Yes, None),
        Ok(verdict) => (Verified::No, why(verdict.why_not())),
        Err(Error::NotFound) => (Verified::No, why("not found")),
        Err(error) => (
            Verified::Unknown,
            why(&format!("could not be read: {error}")),
        ),
    }
}

impl<S: System> Dns for WinDns<S> {
    fn set_split_dns(&self, _tunnel: &str, dns: &SplitDns) -> Result<()> {
        let rules = rules(dns)?;
        if policy_rules_exist()? {
            return Err(Error::Unsupported);
        }
        for (id, rule) in RULES.iter().zip(&rules) {
            write_rule(id, rule)?;
        }
        for id in &RULES[rules.len()..] {
            delete_rule(id)?;
        }
        Ok(())
    }

    fn clear_split_dns(&self) -> Result<()> {
        let mut failed = None;
        for id in RULES.into_iter().chain([CATCH_ALL]) {
            if let Err(error) = delete_rule(id) {
                failed = Some(error);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    fn split_dns_matches(&self, dns: &SplitDns) -> Verified {
        let check = || -> Result<Verified> {
            let Ok(expected) = rules(dns) else {
                return Ok(Verified::No);
            };
            let mut found = Vec::new();
            for id in RULES {
                found.push(read_rule(id)?);
            }
            let wanted = expected.iter().cloned().map(Some);
            let wanted: Vec<_> = wanted
                .chain(std::iter::repeat_n(None, RULES.len() - expected.len()))
                .collect();
            if found != wanted || policy_rules_exist()? {
                return Ok(Verified::No);
            }
            // Each of our rules must be owned by SYSTEM or Administrators:
            // a member of Network Configuration Operators could have made
            // the key first, and could change it.
            for id in &RULES[..expected.len()] {
                if !trusted(id)? {
                    return Ok(Verified::No);
                }
            }
            // Nobody else's rule may take any of our names.
            for (_, names) in others()? {
                if names.iter().any(|name| takes_ours(name, &dns.domains)) {
                    return Ok(Verified::No);
                }
            }
            // Written as asked; whether the resolver took it in, Windows
            // does not say.
            Ok(Verified::Unobservable)
        };
        check().unwrap_or(Verified::Unknown)
    }

    fn set_catch_all_dns(&self, resolvers: &[Ipv4Addr]) -> Result<()> {
        let rule = catch_all(resolvers)?;
        if policy_rules_exist()? {
            return Err(Error::Unsupported);
        }
        if self.foreign_catch_all()? {
            return Err(Error::AlreadyExists);
        }
        write_rule(CATCH_ALL, &rule)
    }

    fn clear_catch_all_dns(&self) -> Result<()> {
        delete_rule(CATCH_ALL)
    }

    fn catch_all_dns_matches(&self, resolvers: &[Ipv4Addr]) -> Verified {
        let check = || -> Result<Verified> {
            let Ok(expected) = catch_all(resolvers) else {
                return Ok(Verified::No);
            };
            if read_rule(CATCH_ALL)? != Some(expected)
                || policy_rules_exist()?
                || !trusted(CATCH_ALL)?
                || self.foreign_catch_all()?
            {
                return Ok(Verified::No);
            }
            Ok(Verified::Unobservable)
        };
        check().unwrap_or(Verified::Unknown)
    }

    fn foreign_catch_all(&self) -> Result<bool> {
        let others = others()?;
        Ok(others
            .iter()
            .any(|(_, names)| names.iter().any(|name| name.trim() == ".")))
    }

    fn dns_block_possible(&self) -> Result<DnsBlock> {
        // Forwarded packets: a VM creator's firewall that is off refuses,
        // and a Windows without one is a gap the user is told of.
        let seen = hyperv_firewall::read()?;
        let lists = others_servers()?;
        let known = known_servers()?;
        let interfaces = self.block.system().interfaces()?;
        let table = routes::networks()?;
        let https = dns_https::answer(&lists, &known, &interfaces, &table);
        Ok(hyperv_rules::possible(seen.as_ref(), https))
    }

    /// Blocks forwarded DNS too, where Windows can, after this machine's.
    fn block_dns(&self, tunnel: &str) -> Result<()> {
        self.block.set(tunnel)?;
        self.forward(tunnel, false)
    }

    fn refresh_dns_block(&self, tunnel: &str) -> Result<()> {
        self.block.refresh(tunnel)?;
        self.forward(tunnel, true)
    }

    /// Never refuses for a claim: the catch-all takes the names a network
    /// announces, so there is nothing else to take back. The Hyper-V rules
    /// go first, whoever's run wrote them: they are stored.
    fn unblock_dns(&self) -> Result<()> {
        hyperv_firewall::remove()?;
        self.block.clear()
    }

    fn dns_block_matches(&self, tunnel: &str) -> Verified {
        let (verified, miss) = self.judge(tunnel);
        *lock(&self.miss) = miss;
        verified
    }

    fn take_dns_block_miss(&self) -> Option<String> {
        lock(&self.miss).take()
    }

    /// Changes nothing: the catch-all takes the names a network announces.
    fn claim_announced(&self, _physical: &PhysicalNetwork) -> Result<()> {
        match self.block.is_there()? && read_rule(CATCH_ALL)?.is_some() {
            true => Ok(()),
            false => Err(Error::NotFound),
        }
    }
}

/// The server lists of somebody else's local name-resolution rules.
pub(super) fn others_servers() -> Result<Vec<String>> {
    let mut lists = Vec::new();
    for (id, _) in others()? {
        let key = open(&format!(r"{LOCAL}\{id}"), KEY_READ)?;
        let list = key.map(|key| value(&key, "GenericDNSServers"));
        if let Some((_, data)) = list.transpose()?.flatten() {
            lists.extend(strings(&data));
        }
    }
    Ok(lists)
}

/// The resolvers Windows knows to answer over HTTPS.
pub(super) fn known_servers() -> Result<Vec<IpAddr>> {
    let key = open(dns_https::KNOWN, KEY_READ)?;
    let names = key.map(|key| subkeys(&key)).transpose()?;
    let names = names.unwrap_or_default().into_iter();
    Ok(names.filter_map(|name| name.parse().ok()).collect())
}

/// The catch-all rule for `resolvers`: the namespace `.`, which every name
/// is under.
fn catch_all(resolvers: &[Ipv4Addr]) -> Result<Rule> {
    if resolvers.is_empty() {
        return Err(Error::InvalidInput);
    }
    let servers = resolvers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    Ok(Rule {
        names: vec![".".to_string()],
        servers: servers.join(";"),
    })
}

/// Whether our key `id` is owned by SYSTEM or Administrators. A member of
/// Network Configuration Operators could have made the key first, and
/// could change it.
fn trusted(id: &str) -> Result<bool> {
    let key = open(&format!(r"{LOCAL}\{id}"), KEY_READ)?;
    let sid = key.as_ref().map(owner).transpose()?;
    Ok(sid.is_some_and(|sid| TRUSTED.contains(&sid.as_str())))
}

/// Every local rule that is not ours, with the names it is for.
fn others() -> Result<Vec<(String, Vec<String>)>> {
    let all = open(LOCAL, KEY_READ)?
        .map(|key| subkeys(&key))
        .transpose()?;
    let mut found = Vec::new();
    for id in all.unwrap_or_default() {
        if RULES.contains(&id.as_str()) || id == CATCH_ALL {
            continue;
        }
        let key = open(&format!(r"{LOCAL}\{id}"), KEY_READ)?;
        if let Some((_, data)) = key.map(|key| value(&key, "Name")).transpose()?.flatten() {
            found.push((id, strings(&data)));
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn dns(domains: usize) -> SplitDns {
        SplitDns {
            resolvers: vec![Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(192, 0, 2, 54)],
            domains: (0..domains).map(|n| format!("d{n}.example")).collect(),
        }
    }

    #[test]
    fn splits_domains_into_rules_of_fifty_with_every_server() {
        let split = rules(&dns(120)).unwrap();
        assert_eq!(
            split
                .iter()
                .map(|rule| rule.names.len())
                .collect::<Vec<_>>(),
            [50, 50, 20]
        );
        assert_eq!(split[0].names[0], ".d0.example");
        assert!(
            split
                .iter()
                .all(|rule| rule.servers == "192.0.2.53;192.0.2.54")
        );
        assert_eq!(
            rules(&dns(RULES.len() * PER_RULE)).unwrap().len(),
            RULES.len()
        );
        assert_eq!(
            rules(&dns(RULES.len() * PER_RULE + 1)),
            Err(Error::InvalidInput)
        );
        assert_eq!(rules(&dns(0)), Err(Error::InvalidInput));
    }

    #[test]
    fn reads_multi_strings_back() {
        let bytes = utf16_bytes(".a.example\0.b.example\0\0".encode_utf16());
        assert_eq!(strings(&bytes), [".a.example", ".b.example"]);
    }

    // The identifiers are how a later version finds these rules: they never
    // change, and none repeats.
    #[test]
    fn the_rule_identifiers_never_change() {
        assert_eq!(PRODUCT_RULES[0], "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B01}");
        let mut unique = PRODUCT_RULES.to_vec();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), PRODUCT_RULES.len());
    }

    // Security rule: a test build writes and deletes only rules of its own,
    // none of which is the product's, so a test cannot touch the rules of a
    // product in use on the same machine.
    #[test]
    fn tests_use_rules_apart_from_the_products() {
        assert_eq!(RULES, TEST_RULES);
        assert_eq!(CATCH_ALL, TEST_CATCH_ALL);
        let product: Vec<_> = PRODUCT_RULES
            .into_iter()
            .chain([PRODUCT_CATCH_ALL])
            .collect();
        let tests: Vec<_> = TEST_RULES.into_iter().chain([TEST_CATCH_ALL]).collect();
        for id in &tests {
            assert!(!product.contains(id), "{id}");
        }
        for set in [product, tests] {
            let mut unique = set.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), set.len());
        }
    }

    #[test]
    fn the_catch_all_identifier_never_changes() {
        assert_eq!(PRODUCT_CATCH_ALL, "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B07}");
    }

    // The catch-all is one rule for the namespace "." with every resolver;
    // with no resolver it is refused, as it would send names nowhere.
    #[test]
    fn the_catch_all_takes_every_name_to_every_resolver() {
        let resolvers = [Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(192, 0, 2, 54)];
        let rule = catch_all(&resolvers).unwrap();
        assert_eq!(rule.names, ["."]);
        assert_eq!(rule.servers, "192.0.2.53;192.0.2.54");
        assert_eq!(catch_all(&[]), Err(Error::InvalidInput));
    }

    // Security rule: the DNS client uses the most specific rule, so another
    // rule for our domain, however written, or for a name under it, takes
    // names from our resolvers. One above or beside it does not.
    #[test]
    fn a_rule_for_our_domain_or_below_it_takes_ours() {
        let ours = ["suite.example".to_string()];
        for taken in [
            ".suite.example",
            "suite.example",
            "SUITE.Example.",
            ".host.suite.example",
            "a.b.suite.example",
            ".bücher.suite.example",
        ] {
            assert!(takes_ours(taken, &ours), "{taken}");
        }
        for apart in [
            ".example",
            "notsuite.example",
            ".suite.example.org",
            "xsuite.example",
            // Another catch-all: our split names are more specific, so it
            // takes none of them. It conflicts with our catch-all only.
            ".",
        ] {
            assert!(!takes_ours(apart, &ours), "{apart}");
        }
    }
}
