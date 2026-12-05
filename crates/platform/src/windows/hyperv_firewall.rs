//! The Hyper-V firewall of this machine, through the management service:
//! reads what is in effect, and writes and deletes our rules
//! (`hyperv_rules` says which).

use windows_sys::Win32::System::Registry::KEY_READ;

use super::dns::{open, strings, value};
use super::hyperv_rules::{
    FIRST_BUILD, NAMESPACE, PROFILE_CLASS, RULE_CLASS, Rule, SETTING_CLASS, Seen, Setting, is_ours,
    plan,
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
    let setting = |row: &[Field]| Setting {
        creator: text(&row[0]),
        enabled: number(&row[1]),
        local_rules: row.get(2).map(number),
    };
    let mut seen = Seen {
        rules: rules.iter().map(|row| rule(row)).collect(),
        settings: settings.iter().map(|row| setting(row)).collect(),
    };
    seen.settings
        .extend(profiles.iter().map(|row| setting(row)));
    Ok(Some(seen))
}

/// Replaces our rules with ones of the other generation that block DNS to
/// `remote`: the new ones are written before the old ones go. Nothing to
/// block deletes them all.
pub(super) fn replace(remote: &[String]) -> Result<()> {
    let mut management = Management::open()?;
    let names = management.read(NAMESPACE, RULE_CLASS, None, &["InstanceID"])?;
    let names: Vec<String> = names.iter().map(|row| text(&row[0])).collect();
    let is_a = names
        .iter()
        .any(|name| is_ours(name) && name.contains("}-a-"));
    let rules = plan(if is_a { 'b' } else { 'a' }, remote);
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

fn text(field: &Field) -> String {
    match field {
        Field::Text(text) => text.clone(),
        _ => String::new(),
    }
}

fn texts(field: &Field) -> Vec<String> {
    match field {
        Field::Texts(texts) => texts.clone(),
        Field::Text(text) => vec![text.clone()],
        _ => Vec::new(),
    }
}

fn number(field: &Field) -> u32 {
    match field {
        Field::Number(number) => *number,
        // A setting that is missing is the default: on.
        _ => 1,
    }
}

/// A rule read in the order of [`RULE_FIELDS`].
fn rule(row: &[Field]) -> Rule {
    Rule {
        name: text(&row[0]),
        enabled: number(&row[1]),
        direction: number(&row[2]),
        action: number(&row[3]),
        priority: match &row[4] {
            Field::Number(number) => *number,
            _ => 0,
        },
        creator: text(&row[5]),
        protocol: text(&row[6]),
        local_addresses: texts(&row[7]),
        local_ports: texts(&row[8]),
        remote_addresses: texts(&row[9]),
        remote_ports: texts(&row[10]),
        profiles: match &row[11] {
            Field::Number(number) => *number,
            _ => 0,
        },
    }
}

/// `rule` as the properties written.
fn fields(rule: &Rule) -> Vec<(&'static str, Field)> {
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
