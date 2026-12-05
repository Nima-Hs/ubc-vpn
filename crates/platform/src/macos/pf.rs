//! Full mode's DNS block on macOS: packet filter (pf) rules in an anchor of
//! the product's own.
//!
//! macOS's own `/etc/pf.conf` evaluates every anchor under `com.apple/`, in
//! the order of their names, so the rules live in `com.apple/000.<the
//! product's id>`, which comes before Apple's own (`100.`, `200.`, ...), and
//! the system's own ruleset is never changed. The rules let DNS (TCP and UDP to
//! [`DNS_PORTS`], either family) out by the loopback interface and by
//! software tunnels, and reject it by every other interface, as a packet
//! leaves. pf judges forwarded packets as they leave too.
//!
//! pf matches an interface by its exact name, so the tunnels are listed by
//! name: the product's, and every other one whose kind the kernel set as a
//! software tunnel's ([`is_software_tunnel`]). A tunnel made later stays
//! blocked until [`Dns::refresh_dns_block`](crate::Dns::refresh_dns_block)
//! lists it. The kernel gives a tunnel's name only to tunnels, so a name
//! still listed after its tunnel went can only come back as a tunnel.
//!
//! pf may be off. The block turns it on with a reference of its own
//! (`pfctl -E`), which keeps it on while anything else's goes, and gives it
//! back when it unblocks (`pfctl -X`). The reference is held in memory: a
//! service that died leaves it taken, and pf on with the system's own rules
//! until the computer restarts. That changes nothing for anyone: those rules
//! pass everything.
//!
//! The rules outlive the process, so whatever is under the anchor is an
//! earlier run's, and is replaced. Nobody but root can put rules there.
//!
//! The check reads everything back each time: the rules, that pf is on, and
//! that pf reaches the anchor with nothing before it that could let DNS out
//! ([`reaches`]). It never answers from what was set.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;

use super::dns::finish;
use super::route_socket::{self, Interface, Kind};
use crate::{DNS_PORTS, Error, Result, Verified, lock};

/// The product's anchor. Never change it: a later version must find an
/// earlier one's rules to remove them.
#[cfg_attr(all(feature = "fake", not(test)), allow(dead_code))]
pub(super) const PRODUCT_ANCHOR: &str = "com.apple/000.io.github.nima-hs.ubc-vpn";
/// The anchor tests use instead, for the same reason as the DNS service id's
/// (see `dns.rs`).
#[cfg(any(test, feature = "fake"))]
pub(super) const TEST_ANCHOR: &str = "com.apple/000.io.github.nima-hs.ubc-vpn.test";
/// The anchor this build uses.
#[cfg(not(any(test, feature = "fake")))]
pub(super) const ANCHOR: &str = PRODUCT_ANCHOR;
#[cfg(any(test, feature = "fake"))]
pub(super) const ANCHOR: &str = TEST_ANCHOR;

const PFCTL: &str = "/sbin/pfctl";
/// The loopback interface.
pub(super) const LOOPBACK: &str = "lo0";
/// The rule of `/etc/pf.conf` that evaluates the anchor.
#[cfg(test)]
const APPLE_ANCHORS: &str = "anchor \"com.apple/*\" all";
/// `IFT_OTHER` in `<net/if_types.h>`: the type the kernel gives a utun
/// (`if_utun.c`).
const IFT_OTHER: u32 = 0x1;
/// `IFNET_FAMILY_UTUN` in `<net/kpi_interface.h>`: a tunnel a program made
/// through the utun control, as VPNs do. The OS's own IPsec tunnels are of
/// `IFNET_FAMILY_IPSEC`, 18.
const FAMILY_UTUN: u32 = 17;

/// Full mode's DNS block under one anchor.
pub(super) struct Pf {
    anchor: &'static str,
    /// The reference that keeps pf on, while this holds one.
    token: Mutex<Option<String>>,
}

impl Pf {
    pub(super) const fn new(anchor: &'static str) -> Self {
        Self {
            anchor,
            token: Mutex::new(None),
        }
    }

    /// The interfaces the rules now let DNS out by, or `None` without our
    /// rules. Rules that are not exactly as [`rules`] writes them for some
    /// list are not ours, and read as `Err`.
    fn listed(&self) -> Result<Option<Vec<String>>> {
        let shown = pfctl(&["-a", self.anchor, "-s", "rules"], None)?;
        let lines = rule_lines(&shown);
        if lines.is_empty() {
            return Ok(None);
        }
        let free = free_in(&lines).ok_or_else(|| unclear(&shown))?;
        match shown_rules(&free) == lines {
            true => Ok(Some(free)),
            false => Err(unclear(&shown)),
        }
    }

    /// Lets DNS out by `tunnel`, the loopback interface and every software
    /// tunnel there is now, and by no other interface.
    fn load(&self, tunnel: &str) -> Result<()> {
        let interfaces = route_socket::interfaces()?;
        let device = interfaces.iter().find(|i| i.name == tunnel);
        let device = device.ok_or(Error::NotFound)?;
        if !is_software_tunnel(device, route_socket::kind(tunnel)) {
            return Err(Error::Failed(format!("{tunnel} is not a tunnel")));
        }
        let free = let_through(&interfaces, tunnel, route_socket::kind);
        // One transaction: the anchor's rules are replaced whole, with no
        // moment without them. pfctl's optimizer is off, so the rules stay
        // in the order written, which says whose block it is.
        let load = ["-o", "none", "-a", self.anchor, "-f", "-"];
        pfctl(&load, Some(&rules(&free)))?;
        Ok(())
    }

    /// Turns pf on with a reference of this process's, unless it holds one
    /// and pf is on. Whoever switches pf off (`pfctl -d`) drops every
    /// reference, so one held then is no longer one, and a new one is taken.
    fn turn_on(&self) -> Result<()> {
        let mut token = lock(&self.token);
        let on = is_on(&pfctl(&["-s", "info"], None)?);
        if token.is_none() || !on {
            let said = pfctl(&["-E"], None)?;
            *token = Some(token_in(&said).ok_or_else(|| unclear(&said))?);
        }
        Ok(())
    }

    pub(super) fn block(&self, tunnel: &str) -> Result<()> {
        self.load(tunnel)?;
        self.turn_on()
    }

    pub(super) fn refresh(&self, tunnel: &str) -> Result<()> {
        match self.listed()? {
            Some(free) if free.first().is_some_and(|first| first == tunnel) => self.block(tunnel),
            _ => Err(Error::NotFound),
        }
    }

    pub(super) fn unblock(&self) -> Result<()> {
        pfctl(&["-a", self.anchor, "-F", "rules"], None)?;
        let mut token = lock(&self.token);
        if let Some(held) = token.as_deref() {
            match pfctl(&["-X", held], None) {
                Ok(_) => {}
                // Dropped already, by whoever switched pf off.
                Err(Error::Failed(said)) if said.contains("token invalid") => {}
                Err(error) => return Err(error),
            }
            *token = None;
        }
        Ok(())
    }

    /// Whether any rules are under the anchor, ours or not. Errors are
    /// pf's own: it answers only to root.
    pub(super) fn any(&self) -> Result<bool> {
        let shown = pfctl(&["-a", self.anchor, "-s", "rules"], None)?;
        Ok(!rule_lines(&shown).is_empty())
    }

    pub(super) fn matches(&self, tunnel: &str) -> Verified {
        let Ok(interfaces) = route_socket::interfaces() else {
            return Verified::Unknown;
        };
        if !interfaces.iter().any(|i| i.name == tunnel) {
            return Verified::No;
        }
        let free = match self.listed() {
            Ok(Some(free)) => free,
            Ok(None) | Err(_) => return Verified::No,
        };
        // Every interface let through is the tunnel, the loopback one, or
        // a software tunnel now, and the tunnel is one of them.
        let allowed = |name: &String| {
            let device = interfaces.iter().find(|i| &i.name == name);
            name == LOOPBACK
                || device.is_some_and(|device| is_software_tunnel(device, route_socket::kind(name)))
        };
        let ours = free.first().is_some_and(|first| first == tunnel);
        if !ours || !free.iter().all(allowed) {
            return Verified::No;
        }
        let on = pfctl(&["-s", "info"], None).map(|info| is_on(&info));
        let reached = reaches(self.anchor, &mut show);
        match (on, reached) {
            (Ok(true), Ok(true)) => Verified::Yes,
            (Ok(_), Ok(_)) => Verified::No,
            _ => Verified::Unknown,
        }
    }
}

/// Whether the kernel made `device` as a software tunnel a program set up,
/// as VPNs' are: of the utun family and type, and point-to-point. Told by
/// what the kernel set, never by the name.
pub(super) fn is_software_tunnel(device: &Interface, kind: Result<Kind>) -> bool {
    let point_to_point = device.flags & libc::IFF_POINTOPOINT != 0;
    let made = kind.is_ok_and(|k| k.kind == IFT_OTHER && k.family == FAMILY_UTUN);
    point_to_point && made && device.name != LOOPBACK
}

/// The interfaces DNS may leave by: `tunnel`, the block's own, first; then
/// the loopback one, and every other software tunnel in `interfaces`,
/// sorted, each once. The order is how the rules say whose block it is:
/// pf itself lets every one of them through alike.
pub(super) fn let_through(
    interfaces: &[Interface],
    tunnel: &str,
    kind: impl Fn(&str) -> Result<Kind>,
) -> Vec<String> {
    let tunnels = interfaces
        .iter()
        .filter(|i| is_software_tunnel(i, kind(&i.name)))
        .map(|i| i.name.clone());
    let mut others: Vec<String> = std::iter::once(LOOPBACK.to_string())
        .chain(tunnels)
        .filter(|name| name != tunnel)
        .collect();
    others.sort();
    others.dedup();
    std::iter::once(tunnel.to_string()).chain(others).collect()
}

/// The rules, as pfctl takes them, that let DNS out by `free` alone.
pub(super) fn rules(free: &[String]) -> String {
    let ports = DNS_PORTS.map(|p| p.to_string()).join(" ");
    let mut text = String::new();
    for name in free {
        text += &format!(
            "pass out quick on {name} proto {{ tcp udp }} to any port {{ {ports} }} no state\n"
        );
    }
    text += &format!("block return out quick proto {{ tcp udp }} to any port {{ {ports} }}\n");
    text
}

/// The rules of [`rules`] as `pfctl -s rules` shows them.
pub(super) fn shown_rules(free: &[String]) -> Vec<String> {
    let each = |head: &str, tail: &str| -> Vec<String> {
        let line =
            |proto, port| format!("{head} proto {proto} from any to any port = {port}{tail}");
        let protos = ["tcp", "udp"].into_iter();
        protos
            .flat_map(|proto| DNS_PORTS.map(|port| line(proto, port)))
            .collect()
    };
    let passes = free
        .iter()
        .flat_map(|name| each(&format!("pass out quick on {name}"), " no state"));
    passes.chain(each("block return out quick", "")).collect()
}

/// The rules in what `pfctl -s rules` writes, without its notes about ALTQ.
pub(super) fn rule_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty() && !line.contains("ALTQ"))
        .map(ToString::to_string)
        .collect()
}

/// The interfaces the pass rules among `lines` name, in order, each once.
/// `None` when a line is not one of ours.
pub(super) fn free_in(lines: &[String]) -> Option<Vec<String>> {
    let mut free: Vec<String> = Vec::new();
    for line in lines {
        if let Some(rest) = line.strip_prefix("pass out quick on ") {
            let name = rest.split(' ').next()?.to_string();
            if free.last() != Some(&name) {
                free.push(name);
            }
        } else if !line.starts_with("block return out quick ") {
            return None;
        }
    }
    Some(free)
}

/// Whether `pfctl -s info` says pf is on.
pub(super) fn is_on(info: &str) -> bool {
    info.lines()
        .next()
        .is_some_and(|line| line.starts_with("Status: Enabled"))
}

/// What pfctl shows of one ruleset: its filter rules, its translation
/// rules, or the anchors under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shown {
    Rules,
    Nat,
    Anchors,
}

/// What pfctl shows of the ruleset at `path`, the main one when empty.
fn show(path: &str, what: Shown) -> Result<String> {
    let what = match what {
        Shown::Rules => "rules",
        Shown::Nat => "nat",
        Shown::Anchors => "Anchors",
    };
    match path.is_empty() {
        true => pfctl(&["-s", what], None),
        false => pfctl(&["-a", path, "-s", what], None),
    }
}

/// The most rulesets [`reaches`] reads, and how deep it goes, before it
/// answers no.
const MOST_RULESETS: usize = 64;
const DEEPEST: usize = 8;

/// Whether pf reaches the anchor `ours` with nothing evaluated before it
/// that could let DNS out unblocked.
///
/// Security rule (#396, condition 4): any rule pf evaluates before ours that
/// passes with `quick`, in the main ruleset or in any anchor it reaches
/// first (an anchor's own `quick` makes every pass in it end the
/// evaluation too), ends it before our rules, unless it cannot match DNS
/// going out ([`could_pass_dns`]). A translation rule with `pass` skips
/// filtering altogether, wherever it is. Every such ruleset is read, and
/// what cannot be read is an error, so the answer is never yes unseen.
pub(super) fn reaches(
    ours: &str,
    show: &mut dyn FnMut(&str, Shown) -> Result<String>,
) -> Result<bool> {
    let mut walk = Walk {
        ours,
        show,
        read: 0,
    };
    if walk.translation_passes("", 0)? {
        return Ok(false);
    }
    Ok(walk.filter("", false, 0)? == Ended::Ours)
}

/// How a ruleset's evaluation ended, for [`reaches`].
#[derive(Debug, PartialEq, Eq)]
enum Ended {
    /// At our anchor.
    Ours,
    /// At a rule that could pass DNS first, or with too much to read.
    Passed,
    /// At its end, with neither.
    Through,
}

struct Walk<'a> {
    ours: &'a str,
    show: &'a mut dyn FnMut(&str, Shown) -> Result<String>,
    read: usize,
}

impl Walk<'_> {
    fn show(&mut self, path: &str, what: Shown) -> Result<Vec<String>> {
        self.read += 1;
        Ok(rule_lines(&(self.show)(path, what)?))
    }

    fn too_much(&self, depth: usize) -> bool {
        depth > DEEPEST || self.read >= MOST_RULESETS
    }

    /// The filter rules at `path`, in order, down to our anchor.
    fn filter(&mut self, path: &str, quick: bool, depth: usize) -> Result<Ended> {
        if self.too_much(depth) {
            return Ok(Ended::Passed);
        }
        for line in self.show(path, Shown::Rules)? {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.first() {
                Some(&"anchor") => {
                    // Once anything matched under an anchor called with
                    // `quick`, nested anchors included, its end ends it all.
                    let inner = quick || words.contains(&"quick");
                    // Only an anchor rule with no conditions surely leads
                    // outbound DNS to ours.
                    let always = unconditional(&line);
                    let Some(children) = self.called(path, &line, depth)? else {
                        return Ok(Ended::Passed);
                    };
                    for child in children {
                        let ended = match child == self.ours {
                            true => Ended::Ours,
                            false => self.filter(&child, inner, depth + 1)?,
                        };
                        match ended {
                            Ended::Through => {}
                            Ended::Ours if !always => return Ok(Ended::Passed),
                            ended => return Ok(ended),
                        }
                    }
                }
                Some(&"pass") if (quick || words.contains(&"quick")) && could_pass_dns(&words) => {
                    return Ok(Ended::Passed);
                }
                _ => {}
            }
        }
        Ok(Ended::Through)
    }

    /// Whether a translation rule at `path`, or in an anchor it calls,
    /// passes what it translates.
    fn translation_passes(&mut self, path: &str, depth: usize) -> Result<bool> {
        if self.too_much(depth) {
            return Ok(true);
        }
        for line in self.show(path, Shown::Nat)? {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.first() {
                Some(&("nat-anchor" | "rdr-anchor" | "binat-anchor")) => {
                    let Some(children) = self.called(path, &line, depth)? else {
                        return Ok(true);
                    };
                    for child in children {
                        if self.translation_passes(&child, depth + 1)? {
                            return Ok(true);
                        }
                    }
                }
                Some(&("nat" | "rdr" | "binat")) if words.get(1) == Some(&"pass") => {
                    return Ok(true);
                }
                _ => {}
            }
        }
        Ok(false)
    }

    /// The anchors the anchor rule `line` at `path` evaluates, in order: the
    /// one it names, or every one under it for `/*`, by name. `None` when
    /// there is too much to read.
    fn called(&mut self, path: &str, line: &str, depth: usize) -> Result<Option<Vec<String>>> {
        let name = line.split('"').nth(1).ok_or_else(|| unclear(line))?;
        if name.split('/').any(|part| part == "..") {
            return Err(unclear(line));
        }
        let full = match (name.strip_prefix('/'), path) {
            (Some(absolute), _) => absolute.to_string(),
            (None, "") => name.to_string(),
            (None, _) => format!("{path}/{name}"),
        };
        let Some(parent) = full.strip_suffix("/*").or((full == "*").then_some("")) else {
            return Ok(Some(vec![full]));
        };
        if self.too_much(depth) {
            return Ok(None);
        }
        let mut children: Vec<String> = self
            .show(parent, Shown::Anchors)?
            .iter()
            .map(|shown| {
                let shown = shown.trim();
                match parent.is_empty() || shown.starts_with(&format!("{parent}/")) {
                    true => shown.to_string(),
                    false => format!("{parent}/{shown}"),
                }
            })
            .collect();
        children.sort();
        Ok(Some(children))
    }
}

/// Whether the anchor rule `line` applies to every packet: nothing but
/// `all` after its name, and `quick`.
pub(super) fn unconditional(line: &str) -> bool {
    let rest: Vec<&str> = line
        .splitn(3, '"')
        .nth(2)
        .unwrap_or("")
        .split_whitespace()
        .collect();
    matches!(rest.as_slice(), ["all"] | ["quick", "all"])
}

/// Whether the pass rule `words` could match DNS going out: unless it is
/// for packets coming in, only for protocols other than TCP and UDP, or only
/// to one port that is not a DNS port. Anything not understood could.
pub(super) fn could_pass_dns(words: &[&str]) -> bool {
    if words.get(1) == Some(&"in") {
        return false;
    }
    let after = |word: &str| {
        let at = words.iter().position(|w| *w == word)?;
        words.get(at + 1).copied()
    };
    if let Some(proto) = after("proto")
        && !matches!(proto, "tcp" | "udp" | "{")
    {
        return false;
    }
    let to = words.iter().position(|w| *w == "to");
    let port = to.and_then(|to| {
        let rest = &words[to..];
        let at = rest.iter().position(|w| *w == "port")?;
        match (rest.get(at + 1), rest.get(at + 2)) {
            (Some(&"="), Some(number)) => number.parse::<u16>().ok(),
            _ => None,
        }
    });
    port.is_none_or(|port| DNS_PORTS.contains(&port))
}

/// The reference `pfctl -E` gave, in what it wrote.
pub(super) fn token_in(text: &str) -> Option<String> {
    let rest = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Token : "))?;
    let token = rest.trim();
    (!token.is_empty() && token.bytes().all(|b| b.is_ascii_digit())).then(|| token.to_string())
}

fn unclear(text: &str) -> Error {
    Error::Failed(format!("pfctl: not understood: {text:?}"))
}

/// The most of pfctl's output that is read.
const MOST_OUTPUT: u64 = 4 << 20;

/// What pfctl writes, both streams together, run with `args` and `input` on
/// its standard input.
///
/// Security rule: nothing from the environment reaches it, and it starts in
/// `/`, as the system's other tools are run here.
fn pfctl(args: &[&str], input: Option<&str>) -> Result<String> {
    let mut command = Command::new(PFCTL);
    command
        .args(args)
        .env_clear()
        .current_dir("/")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let failed = |error: std::io::Error| Error::Failed(format!("could not run pfctl: {error}"));
    let mut child = command.spawn().map_err(failed)?;
    let read = |stream: Option<Box<dyn Read + Send>>| {
        thread::spawn(move || {
            let mut text = String::new();
            if let Some(stream) = stream {
                let _ = stream.take(MOST_OUTPUT).read_to_string(&mut text);
            }
            text
        })
    };
    let out = read(
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    let err = read(
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        let written = stdin.write_all(text.as_bytes());
        drop(stdin);
        written.map_err(failed)?;
    }
    let status = finish(&mut child)?;
    let lost = |_| Error::Failed("pfctl's output was lost".to_string());
    let text = out.join().map_err(lost)? + &err.join().map_err(lost)?;
    match status.success() {
        true => Ok(text),
        false if text.contains("Permission denied") => Err(Error::PermissionDenied),
        false => Err(Error::Failed(format!("pfctl {args:?}: {status}: {text}"))),
    }
}

#[cfg(test)]
#[path = "pf_tests.rs"]
pub(super) mod tests;
