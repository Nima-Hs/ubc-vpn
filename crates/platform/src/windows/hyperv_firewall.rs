//! The Hyper-V firewall of this machine, through the management service:
//! reads what is in effect, and writes and deletes our rules
//! (`hyperv_rules` says which).

use windows_sys::Win32::System::Registry::KEY_READ;

use super::dns::{open, strings, value};
use super::hyperv_rules::{
    FIRST_BUILD, NAMESPACE, PROFILE_CLASS, RULE_CLASS, Rule, SETTING_CLASS, Seen, Setting, is_ours,
    next_generation, plan,
};
use super::management::{Field, Management};
use crate::{Error, Result};

/// Where Windows keeps its build number.
const VERSION_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
/// The store whose rules and settings are in effect, from every source.
const ACTIVE: &str = "ActiveStore";
/// The properties of a rule this reads, in the order [`rule`] takes them.
const RULE_FIELDS: [&str; 12] = [
    "InstanceID",
    "Enabled",
    "Direction",
    "Action",
    "RulePriority",
    "VMCreatorId",
    "Protocol",
    "LocalAddresses",
    "LocalPorts",
    "RemoteAddresses",
    "RemotePorts",
    "Profiles",
];

/// Whether this Windows applies Hyper-V firewall rules.
pub(super) fn is_supported() -> Result<bool> {
    let Some(key) = open(VERSION_KEY, KEY_READ)? else {
        return Ok(false);
    };
    let Some((_, data)) = value(&key, "CurrentBuildNumber")? else {
        return Ok(false);
    };
    let build = strings(&data)
        .first()
        .and_then(|one| one.trim().parse::<u32>().ok());
    Ok(build.is_some_and(|build| build >= FIRST_BUILD))
}

/// What the Hyper-V firewall has in effect, or `None` where it has none.
pub(super) fn read() -> Result<Option<Seen>> {
    if !is_supported()? {
        return Ok(None);
    }
    let mut management = match Management::open() {
        Err(Error::Unsupported) => return Ok(None),
        opened => opened?,
    };
    let rules = match management.read(NAMESPACE, RULE_CLASS, Some(ACTIVE), &RULE_FIELDS) {
        Err(Error::Unsupported) => return Ok(None),
        rows => rows?,
    };
    let settings = management.read(NAMESPACE, SETTING_CLASS, Some(ACTIVE), &["Name", "Enabled"])?;
    let profiles = ["Name", "Enabled", "AllowLocalFirewallRules"];
    let profiles = management.read(NAMESPACE, PROFILE_CLASS, Some(ACTIVE), &profiles)?;
    let mut seen = Seen {
        rules: rules.iter().map(|row| rule(row)).collect::<Result<_>>()?,
        settings: settings
            .iter()
            .map(|row| setting(row))
            .collect::<Result<_>>()?,
    };
    for row in &profiles {
        seen.settings.push(setting(row)?);
    }
    Ok(Some(seen))
}

/// Replaces our rules with ones of the generation not there that block DNS
/// to `remote`: the new ones are written before the old ones go. Nothing to
/// block deletes them all.
pub(super) fn replace(remote: &[String]) -> Result<()> {
    let mut management = Management::open()?;
    let names = management.read(NAMESPACE, RULE_CLASS, None, &["InstanceID"])?;
    let names: Vec<String> = names
        .iter()
        .map(|row| text(&row[0]))
        .collect::<Result<_>>()?;
    let (generation, clear) = next_generation(&names);
    let rules = plan(generation, remote);
    if clear {
        let infix = format!("}}-{generation}-");
        let stale = |name: &str| is_ours(name) && name.contains(&infix);
        management.delete(NAMESPACE, RULE_CLASS, "InstanceID", &stale)?;
    }
    for one in &rules {
        management.create(NAMESPACE, RULE_CLASS, &fields(one))?;
    }
    let keep: Vec<&str> = rules.iter().map(|one| one.name.as_str()).collect();
    let doomed = |name: &str| is_ours(name) && !keep.contains(&name);
    management.delete(NAMESPACE, RULE_CLASS, "InstanceID", &doomed)
}

/// Deletes our rules, an earlier run's included. Succeeds where there are
/// none, or no Hyper-V firewall.
pub(super) fn remove() -> Result<()> {
    if !is_supported()? {
        return Ok(());
    }
    let mut management = match Management::open() {
        Err(Error::Unsupported) => return Ok(()),
        opened => opened?,
    };
    match management.delete(NAMESPACE, RULE_CLASS, "InstanceID", &is_ours) {
        Err(Error::Unsupported) => Ok(()),
        done => done,
    }
}

/// The wanted rules that block DNS to `remote`, of the generation now there.
pub(super) fn wanted(seen: &Seen, remote: &[String]) -> Vec<Rule> {
    let is_b = seen
        .rules
        .iter()
        .any(|one| is_ours(&one.name) && one.name.contains("}-b-"));
    plan(if is_b { 'b' } else { 'a' }, remote)
}

/// A value of a type this does not read: an error, so that nothing is
/// taken as a harmless default.
fn unread(field: &Field) -> Error {
    Error::Failed(format!(
        "a Hyper-V firewall value of another type: {field:?}"
    ))
}

fn text(field: &Field) -> Result<String> {
    match field {
        Field::Text(text) => Ok(text.clone()),
        Field::Null => Ok(String::new()),
        other => Err(unread(other)),
    }
}

fn texts(field: &Field) -> Result<Vec<String>> {
    match field {
        Field::Texts(texts) => Ok(texts.clone()),
        Field::Text(text) => Ok(vec![text.clone()]),
        Field::Null => Ok(Vec::new()),
        other => Err(unread(other)),
    }
}

/// A number, or `null` where there is none.
fn number(field: &Field, null: u32) -> Result<u32> {
    match field {
        Field::Number(number) => Ok(*number),
        Field::Null => Ok(null),
        other => Err(unread(other)),
    }
}

/// Not configured, which leaves a setting as Windows has it: on.
const NOT_CONFIGURED: u32 = 2;

/// A setting of a VM creator or a profile, read in the order name, enabled
/// and, for a profile, whether local rules apply.
pub(super) fn setting(row: &[Field]) -> Result<Setting> {
    Ok(Setting {
        creator: text(&row[0])?,
        enabled: number(&row[1], NOT_CONFIGURED)?,
        local_rules: row
            .get(2)
            .map(|one| number(one, NOT_CONFIGURED))
            .transpose()?,
    })
}

/// A rule read in the order of [`RULE_FIELDS`]. Where a value is empty it is
/// read as the one that lets the most out: somebody else's rule then counts
/// against ours, and ours no longer reads back as written.
pub(super) fn rule(row: &[Field]) -> Result<Rule> {
    Ok(Rule {
        name: text(&row[0])?,
        enabled: number(&row[1], 1)?,
        direction: number(&row[2], 2)?,
        action: number(&row[3], 2)?,
        priority: number(&row[4], 0)?,
        creator: text(&row[5])?,
        protocol: text(&row[6])?,
        local_addresses: texts(&row[7])?,
        local_ports: texts(&row[8])?,
        remote_addresses: texts(&row[9])?,
        remote_ports: texts(&row[10])?,
        profiles: number(&row[11], 0)?,
    })
}

/// `rule` as the properties written.
pub(super) fn fields(rule: &Rule) -> Vec<(&'static str, Field)> {
    vec![
        ("InstanceID", Field::Text(rule.name.clone())),
        ("ElementName", Field::Text(rule.name.clone())),
        ("Enabled", Field::Number(rule.enabled)),
        ("Direction", Field::Number(rule.direction)),
        ("Action", Field::Number(rule.action)),
        ("RulePriority", Field::Number(rule.priority)),
        ("VMCreatorId", Field::Text(rule.creator.clone())),
        ("Protocol", Field::Text(rule.protocol.clone())),
        (
            "RemoteAddresses",
            Field::Texts(rule.remote_addresses.clone()),
        ),
        ("RemotePorts", Field::Texts(rule.remote_ports.clone())),
    ]
}
