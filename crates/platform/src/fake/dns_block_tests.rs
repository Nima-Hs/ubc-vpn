//! Tests of the fake's DNS block, and that the shared check fails what is
//! wrong.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::suite::{BlockInterfaces, BlockWorld, Missing, Probe, check_dns_block};
use crate::{Dns, DnsBlock, Routes};

use super::*;

const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const RESOLVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
const TUNNEL: &str = "fake-tun0";
const SECOND: &str = "fake-tun1";
const TAP: &str = "fake-tap0";
const BRIDGE: &str = "fake-br0";
const IPSEC: &str = "fake-xfrm0";
/// Starts as the software tunnels' names do.
const LOOKALIKE: &str = "fake-tun9";
const UNKNOWN: &str = "fake-odd0";
const MISSING: &str = "fake-gone0";
/// The tunnel of a run that died.
const OLD: &str = "fake-tun-old";

const INTERFACES: BlockInterfaces<'static> = BlockInterfaces {
    tunnel: TUNNEL,
    second: SECOND,
    loopback: LO,
    card: PHYSICAL_INTERFACE,
    layer2: Ok(TAP),
    bridge: Ok(BRIDGE),
    ipsec: Ok(IPSEC),
    lookalike: Ok(LOOKALIKE),
    unknown: Ok(UNKNOWN),
    missing: MISSING,
    forwarded: Ok(()),
};

fn fake() -> Fake {
    let fake = Fake::new();
    fake.add_software_tunnel(TUNNEL);
    fake.add_software_tunnel(SECOND);
    fake.set_device(MISSING, false);
    fake
}

/// Puts somebody else's rules in place of the usual way.
type PutTheirs = fn(&Altered, bool) -> std::result::Result<(), Missing>;

/// The fake with a method replaced, or the machine it runs on.
///
/// The counts are of the calls that worked, so that a replacement can be
/// wrong at one step alone.
struct Altered {
    fake: Fake,
    neighbour: AtomicBool,
    blocks: AtomicUsize,
    refreshes: AtomicUsize,
    unblocks: AtomicUsize,
    possible: Option<fn(&Altered) -> Result<DnsBlock>>,
    block: Option<fn(&Altered, &str) -> Result<()>>,
    refresh: Option<fn(&Altered, &str) -> Result<()>>,
    unblock: Option<fn(&Altered) -> Result<()>>,
    matches: Option<fn(&Altered, &str) -> Verified>,
    claim: Option<fn(&Altered) -> Result<()>>,
    leaves: Option<fn(&Altered, Probe<'_>) -> bool>,
    watch_blind: bool,
    /// Whether somebody else's rules can be put only once.
    theirs_once: bool,
    theirs_put: AtomicBool,
    put: Option<PutTheirs>,
    interfaces: BlockInterfaces<'static>,
    /// What the check printed.
    said: Mutex<Vec<String>>,
}

impl Altered {
    fn new() -> Self {
        Self {
            fake: fake(),
            neighbour: AtomicBool::new(false),
            blocks: AtomicUsize::new(0),
            refreshes: AtomicUsize::new(0),
            unblocks: AtomicUsize::new(0),
            possible: None,
            block: None,
            refresh: None,
            unblock: None,
            matches: None,
            claim: None,
            leaves: None,
            watch_blind: false,
            theirs_once: false,
            theirs_put: AtomicBool::new(false),
            put: None,
            interfaces: INTERFACES,
            said: Mutex::new(Vec::new()),
        }
    }

    /// How many blocks, refreshes and unblocks worked so far.
    fn done(&self) -> [usize; 3] {
        [&self.blocks, &self.refreshes, &self.unblocks].map(|n| n.load(Ordering::SeqCst))
    }

    fn block_tunnel(&self) -> Option<String> {
        self.fake.applied().dns_block
    }

    fn is_blocked(&self) -> bool {
        self.block_tunnel().is_some()
    }

    fn theirs(&self) -> bool {
        self.fake.state().foreign_block
    }

    fn check(&self) {
        let physical = self.fake.capture_physical(GATEWAY).unwrap();
        check_dns_block(self, &self.interfaces, self, &physical);
    }
}

fn counted(outcome: Result<()>, count: &AtomicUsize) -> Result<()> {
    if outcome.is_ok() {
        count.fetch_add(1, Ordering::SeqCst);
    }
    outcome
}

impl Dns for Altered {
    fn set_split_dns(&self, tunnel: &str, dns: &SplitDns) -> Result<()> {
        self.fake.set_split_dns(tunnel, dns)
    }
    fn clear_split_dns(&self) -> Result<()> {
        self.fake.clear_split_dns()
    }
    fn split_dns_matches(&self, dns: &SplitDns) -> Verified {
        self.fake.split_dns_matches(dns)
    }
    fn set_catch_all_dns(&self, resolvers: &[Ipv4Addr]) -> Result<()> {
        self.fake.set_catch_all_dns(resolvers)
    }
    fn clear_catch_all_dns(&self) -> Result<()> {
        self.fake.clear_catch_all_dns()
    }
    fn catch_all_dns_matches(&self, resolvers: &[Ipv4Addr]) -> Verified {
        self.fake.catch_all_dns_matches(resolvers)
    }
    fn foreign_catch_all(&self) -> Result<bool> {
        self.fake.foreign_catch_all()
    }
    fn dns_block_possible(&self) -> Result<DnsBlock> {
        let usual = || self.fake.dns_block_possible();
        self.possible.map_or_else(usual, |f| f(self))
    }
    fn block_dns(&self, tunnel: &str) -> Result<()> {
        let usual = || self.fake.block_dns(tunnel);
        let outcome = self.block.map_or_else(usual, |f| f(self, tunnel));
        counted(outcome, &self.blocks)
    }
    fn refresh_dns_block(&self, tunnel: &str) -> Result<()> {
        let usual = || self.fake.refresh_dns_block(tunnel);
        let outcome = self.refresh.map_or_else(usual, |f| f(self, tunnel));
        counted(outcome, &self.refreshes)
    }
    fn unblock_dns(&self) -> Result<()> {
        let usual = || self.fake.unblock_dns();
        let outcome = self.unblock.map_or_else(usual, |f| f(self));
        counted(outcome, &self.unblocks)
    }
    fn dns_block_matches(&self, tunnel: &str) -> Verified {
        let usual = || self.fake.dns_block_matches(tunnel);
        self.matches.map_or_else(usual, |f| f(self, tunnel))
    }
    fn claim_announced(&self, physical: &PhysicalNetwork) -> Result<()> {
        let usual = || self.fake.claim_announced(physical);
        self.claim.map_or_else(usual, |f| f(self))
    }
}

impl BlockWorld for Altered {
    fn leaves(&self, probe: Probe<'_>) -> bool {
        let usual = || self.fake.leaves(probe.interface, probe.port);
        self.leaves.map_or_else(usual, |f| f(self, probe))
    }
    fn leaving_during(&self, interface: &str, change: &mut dyn FnMut()) -> usize {
        let open = usize::from(self.fake.leaves(interface, 53));
        let gaps = self.fake.dns_block_gaps();
        change();
        match self.watch_blind {
            true => 0,
            false => open + self.fake.dns_block_gaps() - gaps,
        }
    }
    fn put_theirs(&self, beside: bool) -> std::result::Result<(), Missing> {
        if let Some(put) = self.put {
            return put(self, beside);
        }
        if self.theirs_put.swap(true, Ordering::SeqCst) && self.theirs_once {
            return Err(Missing::Os("only once"));
        }
        self.fake.set_foreign_block(true);
        Ok(())
    }
    fn theirs_are_there(&self) -> bool {
        self.theirs()
    }
    fn take_theirs(&self) {
        self.fake.set_foreign_block(false);
    }
    fn set_neighbour(&self, present: bool) {
        self.neighbour.store(present, Ordering::SeqCst);
    }
    fn neighbour_is_there(&self) -> bool {
        self.neighbour.load(Ordering::SeqCst)
    }
    fn tamper(&self) {
        self.fake.tamper_with_dns_block();
    }
    fn leave_behind(&self) {
        self.fake.leave_dns_block(OLD);
    }
    fn say(&self, line: &str) {
        self.said.lock().unwrap().push(line.to_string());
    }
}

/// Makes a fake wrong in one way.
type Alter = fn(&mut Altered);

/// Runs the shared check on the fake altered by `alter`, and returns the
/// message it failed with.
fn failure(alter: Alter) -> Option<String> {
    let mut altered = Altered::new();
    alter(&mut altered);
    let run = std::panic::AssertUnwindSafe(|| altered.check());
    let panic = std::panic::catch_unwind(run).err()?;
    let text = panic.downcast_ref::<String>().cloned();
    let text = text.or_else(|| panic.downcast_ref::<&str>().map(ToString::to_string));
    Some(text.unwrap_or_default())
}

/// Checks that each altered fake fails at the step it is named for.
///
/// The message must hold the step's own, so that another step cannot stand
/// in for one that was removed.
fn assert_each_fails(wrong: &[(&str, Alter)]) {
    for (step, alter) in wrong {
        let message = failure(*alter).unwrap_or_else(|| panic!("passed: {step}"));
        let named = message.lines().next().unwrap_or_default();
        // A probe's step goes on with the interface or the packet.
        let goes_on = [", ", ": Probe"].map(|rest| format!(": {step}{rest}"));
        let there = named == *step
            || named.ends_with(&format!(": {step}"))
            || goes_on.iter().any(|text| named.contains(text));
        assert!(there, "{step} failed elsewhere: {message}");
    }
}

#[test]
fn passes_the_shared_dns_block_check_and_ends_clean() {
    let altered = Altered::new();
    altered.check();
    assert_eq!(altered.fake.applied(), Applied::default());
    assert!(!altered.neighbour_is_there());
}

// An OS that keeps others out, or cannot have an interface, still passes.
#[test]
fn the_shared_dns_block_check_passes_without_what_an_os_cannot_have() {
    let altered = Altered::new();
    let physical = altered.fake.capture_physical(GATEWAY).unwrap();
    let interfaces = BlockInterfaces {
        layer2: Err(Missing::Os("it has none")),
        ipsec: Err(Missing::Machine {
            why: "no keys",
            tested: "the other runner",
        }),
        ..INTERFACES
    };
    check_dns_block(&altered, &interfaces, &Alone(&altered), &physical);
    // Forwarded packets that this machine cannot send keep the answer.
    let interfaces = BlockInterfaces {
        forwarded: Err(machine("no VM", "by hand")),
        ..interfaces
    };
    check_dns_block(&altered, &interfaces, &Alone(&altered), &physical);
    let said = altered.said.lock().unwrap();
    let left_out = |line: &str| format!("DNS BLOCK LEFT OUT {line}");
    let interfaces = [
        "a layer-2 tunnel: the OS cannot: it has none",
        "an IPsec interface: this machine cannot: no keys; tested instead: the other runner",
    ];
    let theirs = [
        "somebody else's rules beside ours: the OS cannot: it keeps others out",
        "somebody else's rules alone: the OS cannot: it keeps others out",
    ];
    let forwarded = "forwarded packets: this machine cannot: no VM; tested instead: by hand";
    let wanted = [&interfaces[..], &theirs, &interfaces, &[forwarded], &theirs].concat();
    assert_eq!(*said, wanted.into_iter().map(left_out).collect::<Vec<_>>());
}

// An OS that cannot block forwarded packets passes by saying so, and its
// forwarded DNS is seen to leave.
#[test]
fn the_shared_dns_block_check_passes_an_os_that_says_forwarded_is_not_blocked() {
    let mut altered = Altered::new();
    altered.interfaces.forwarded = Err(NONE);
    altered.possible = Some(|_| Ok(DnsBlock::ForwardedNotBlocked));
    altered.leaves = Some(|a, p| p.forwarded || a.fake.leaves(p.interface, p.port));
    altered.check();
    let said = altered.said.lock().unwrap();
    let line = "DNS BLOCK LEFT OUT forwarded packets: the OS cannot: it has none";
    assert!(said.iter().any(|one| one == line), "{said:?}");
}

// A machine that cannot send forwarded packets is not asked to.
#[test]
fn the_shared_dns_block_check_sends_no_forwarded_packet_a_machine_cannot() {
    let mut altered = Altered::new();
    altered.interfaces.forwarded = Err(machine("no VM", "by hand"));
    altered.leaves = Some(|a, p| {
        assert!(!p.forwarded, "probed forwarded packets: {p:?}");
        a.fake.leaves(p.interface, p.port)
    });
    altered.check();
}

const NONE: Missing = Missing::Os("it has none");

/// Why this machine cannot have an interface, without saying enough.
const fn machine(why: &'static str, tested: &'static str) -> Missing {
    Missing::Machine { why, tested }
}

#[test]
fn the_shared_dns_block_check_fails_what_is_left_out_without_saying_enough() {
    assert_each_fails(&[
        ("no reason for a layer-2 tunnel", |a| {
            a.interfaces.layer2 = Err(Missing::Os(""));
        }),
        ("no reason for a bridge or a VLAN", |a| {
            a.interfaces.bridge = Err(Missing::Os(" \n"));
        }),
        ("no reason for an IPsec interface", |a| {
            a.interfaces.ipsec = Err(machine(" ", "the other runner"));
        }),
        ("tested nowhere: a lookalike", |a| {
            a.interfaces.lookalike = Err(machine("no room", " "));
        }),
        ("tested nowhere: an unknown type", |a| {
            a.interfaces.unknown = Err(machine("no room", ""));
        }),
        ("every kind is left out", |a| {
            a.interfaces.layer2 = Err(NONE);
            a.interfaces.bridge = Err(NONE);
            a.interfaces.ipsec = Err(NONE);
            a.interfaces.lookalike = Err(NONE);
            a.interfaces.unknown = Err(NONE);
        }),
        ("no reason for forwarded packets", |a| {
            a.interfaces.forwarded = Err(Missing::Os(" "));
            a.possible = Some(|_| Ok(DnsBlock::ForwardedNotBlocked));
        }),
        ("no reason for forwarded packets", |a| {
            a.interfaces.forwarded = Err(machine("", "by hand"));
        }),
        ("tested nowhere: forwarded packets", |a| {
            a.interfaces.forwarded = Err(machine("no VM", " "));
        }),
        ("no reason for somebody else's rules beside ours", |a| {
            a.put = Some(|_, _| Err(Missing::Os("")));
        }),
        ("no reason for somebody else's rules alone", |a| {
            a.put = Some(|_, beside| Err(Missing::Os(if beside { "none" } else { " " })));
        }),
        ("left behind: somebody else's rules beside ours", |a| {
            a.put = Some(|a, _| {
                a.fake.set_foreign_block(true);
                Err(NONE)
            });
        }),
        ("left behind: somebody else's rules alone", |a| {
            a.put = Some(|a, beside| {
                a.fake.set_foreign_block(!beside);
                Err(NONE)
            });
        }),
    ]);
}

// One interface cannot stand for two kinds.
#[test]
fn the_shared_dns_block_check_fails_one_interface_named_twice() {
    let twice: [Alter; 9] = [
        |a| a.interfaces.second = TUNNEL,
        |a| a.interfaces.loopback = SECOND,
        |a| a.interfaces.card = TUNNEL,
        |a| a.interfaces.layer2 = Ok(PHYSICAL_INTERFACE),
        |a| a.interfaces.bridge = Ok(TAP),
        |a| a.interfaces.ipsec = Ok(PHYSICAL_INTERFACE),
        |a| a.interfaces.lookalike = Ok(SECOND),
        |a| a.interfaces.unknown = Ok(LOOKALIKE),
        |a| a.interfaces.missing = BRIDGE,
    ];
    for (n, alter) in twice.into_iter().enumerate() {
        let message = failure(alter).unwrap_or_else(|| panic!("passed: {n}"));
        assert!(message.starts_with("one name twice: "), "{n}: {message}");
    }
}

/// A machine whose OS lets nobody else under the product's name.
struct Alone<'a>(&'a Altered);

impl BlockWorld for Alone<'_> {
    fn leaves(&self, probe: Probe<'_>) -> bool {
        self.0.leaves(probe)
    }
    fn leaving_during(&self, interface: &str, change: &mut dyn FnMut()) -> usize {
        self.0.leaving_during(interface, change)
    }
    fn put_theirs(&self, _beside: bool) -> std::result::Result<(), Missing> {
        Err(Missing::Os("it keeps others out"))
    }
    fn theirs_are_there(&self) -> bool {
        false
    }
    fn take_theirs(&self) {}
    fn set_neighbour(&self, present: bool) {
        self.0.set_neighbour(present);
    }
    fn neighbour_is_there(&self) -> bool {
        self.0.neighbour_is_there()
    }
    fn tamper(&self) {
        self.0.tamper();
    }
    fn leave_behind(&self) {
        self.0.leave_behind();
    }
    fn say(&self, line: &str) {
        BlockWorld::say(self.0, line);
    }
}

#[test]
fn the_shared_dns_block_check_fails_a_block_that_lets_dns_out() {
    let blocked = |interface: &str| format!("blocked, {interface}");
    let cases: [(String, Alter); 14] = [
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|_, _| true)
        }),
        // A list of what to block, not of what to let through.
        (blocked(TAP), |a| {
            a.leaves =
                Some(|a, p| a.fake.leaves(p.interface, p.port) || is_not(p, &[PHYSICAL_INTERFACE]));
        }),
        (blocked(TAP), |a| {
            a.leaves = Some(|a, p| p.interface == TAP || a.fake.leaves(p.interface, p.port));
        }),
        (blocked(BRIDGE), |a| {
            a.leaves = Some(|a, p| p.interface == BRIDGE || a.fake.leaves(p.interface, p.port));
        }),
        (blocked(IPSEC), |a| {
            a.leaves = Some(|a, p| p.interface == IPSEC || a.fake.leaves(p.interface, p.port));
        }),
        // Told by its name.
        (blocked(LOOKALIKE), |a| {
            a.leaves = Some(|a, p| {
                p.interface.starts_with("fake-tun") || a.fake.leaves(p.interface, p.port)
            });
        }),
        // A list of the kinds to block that misses the rest.
        (blocked(UNKNOWN), |a| {
            a.leaves = Some(|a, p| {
                let listed = [PHYSICAL_INTERFACE, TAP, BRIDGE, IPSEC, LOOKALIKE];
                a.fake.leaves(p.interface, p.port) || is_not(p, &listed)
            });
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| p.forwarded || a.fake.leaves(p.interface, p.port));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| !p.forwarded || a.fake.leaves(p.interface, p.port));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| p.v6 || a.fake.leaves(p.interface, p.port));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| p.tcp || a.fake.leaves(p.interface, p.port));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| !p.tcp || a.fake.leaves(p.interface, p.port));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| p.port == 53 || a.fake.leaves(p.interface, p.port));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| p.port == 853 || a.fake.leaves(p.interface, p.port));
        }),
    ];
    for (step, alter) in &cases {
        assert_each_fails(&[(step.as_str(), *alter)]);
    }
}

fn is_not(probe: Probe<'_>, listed: &[&str]) -> bool {
    !listed.contains(&probe.interface)
}

#[test]
fn the_shared_dns_block_check_fails_a_block_that_takes_too_much() {
    let blocked = |interface: &str| format!("blocked, {interface}");
    let cases: [(String, Alter); 9] = [
        (blocked(TUNNEL), |a| {
            a.leaves = Some(|a, p| usual_but(a, p, p.interface != TUNNEL));
        }),
        (blocked(SECOND), |a| {
            a.leaves = Some(|a, p| usual_but(a, p, p.interface != SECOND));
        }),
        (blocked(LO), |a| {
            a.leaves = Some(|a, p| usual_but(a, p, p.interface != LO));
        }),
        (blocked(TUNNEL), |a| {
            a.leaves = Some(|a, p| usual_but(a, p, p.interface != TUNNEL || !p.forwarded));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| usual_but(a, p, p.port != 443));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| usual_but(a, p, p.port != 52));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| usual_but(a, p, p.port != 54));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| usual_but(a, p, p.port != 852));
        }),
        (blocked(PHYSICAL_INTERFACE), |a| {
            a.leaves = Some(|a, p| usual_but(a, p, p.port != 854));
        }),
    ];
    for (step, alter) in &cases {
        assert_each_fails(&[(step.as_str(), *alter)]);
    }
}

/// What the fake lets out, less what `or` rules out while it blocks.
fn usual_but(altered: &Altered, probe: Probe<'_>, or: bool) -> bool {
    altered.fake.leaves(probe.interface, probe.port) && (or || !altered.is_blocked())
}

/// Whether DNS is let out everywhere, as the fake says, or because `open`.
fn or_open(altered: &Altered, probe: Probe<'_>, open: bool) -> bool {
    open || altered.fake.leaves(probe.interface, probe.port)
}

/// What the fake lets out, less DNS by the network card when `blind`.
fn or_blind(altered: &Altered, probe: Probe<'_>, blind: bool) -> bool {
    let dns = DNS_PORTS.contains(&probe.port) && probe.interface == PHYSICAL_INTERFACE;
    altered.fake.leaves(probe.interface, probe.port) && !(blind && dns)
}

#[test]
fn the_shared_dns_block_check_fails_a_block_that_goes_away() {
    assert_each_fails(&[
        ("blocked again", |a| {
            a.leaves = Some(|a, p| or_open(a, p, a.done()[0] == 2 && a.is_blocked()));
        }),
        ("refreshed", |a| {
            a.leaves = Some(|a, p| or_open(a, p, a.done()[..2] == [2, 1]));
        }),
        ("mended", |a| {
            a.leaves = Some(|a, p| or_open(a, p, a.done()[0] == 3));
        }),
        ("moved", |a| {
            a.leaves = Some(|a, p| or_open(a, p, a.done()[0] == 4));
        }),
        ("block again: DNS left meanwhile", |a| {
            a.block = Some(|a, tunnel| {
                if a.done()[0] == 1 && tunnel == TUNNEL {
                    a.fake.unblock_dns()?;
                }
                a.fake.block_dns(tunnel)
            });
        }),
        ("refresh: DNS left meanwhile", |a| {
            a.refresh = Some(|a, tunnel| {
                a.fake.refresh_dns_block(tunnel)?;
                a.fake.unblock_dns()?;
                a.fake.block_dns(tunnel)
            });
        }),
        ("move: DNS left meanwhile", |a| {
            a.block = Some(|a, tunnel| {
                if a.block_tunnel().is_some_and(|set| set != tunnel) && tunnel == SECOND {
                    a.fake.unblock_dns()?;
                }
                a.fake.block_dns(tunnel)
            });
        }),
    ]);
}

#[test]
fn the_shared_dns_block_check_fails_a_block_that_stays() {
    assert_each_fails(&[
        ("before", |a| {
            a.leaves = Some(|a, p| or_blind(a, p, a.done()[0] == 0));
        }),
        ("unblocked beside theirs", |a| {
            a.unblock = Some(|a| match a.theirs() {
                true => Ok(()),
                false => a.fake.unblock_dns(),
            });
        }),
        ("unblocked", |a| {
            a.leaves = Some(|a, p| or_blind(a, p, a.done()[..] == [5, 1, 4]));
        }),
        ("an earlier run's removed", |a| {
            a.unblock = Some(|a| match a.block_tunnel().as_deref() {
                Some(OLD) => Ok(()),
                _ => a.fake.unblock_dns(),
            });
        }),
        ("at the end", |a| {
            a.leaves = Some(|a, p| or_blind(a, p, a.done()[..] == [6, 1, 6]));
        }),
        ("another's rules were removed", |a| {
            a.unblock = Some(|a| {
                a.set_neighbour(false);
                a.fake.unblock_dns()
            });
        }),
        ("the watch sees nothing", |a| a.watch_blind = true),
        ("theirs again", |a| a.theirs_once = true),
    ]);
}

/// The fake's answer, or the opposite while `lie`.
fn or_lie(altered: &Altered, tunnel: &str, lie: bool) -> Verified {
    match (altered.fake.dns_block_matches(tunnel), lie) {
        (Verified::Yes, true) => Verified::No,
        (_, true) => Verified::Yes,
        (answer, false) => answer,
    }
}

#[test]
fn the_shared_dns_block_check_fails_a_wrong_answer_of_the_match() {
    assert_each_fails(&[
        ("matches before", |a| {
            a.matches = Some(|a, t| or_lie(a, t, a.done()[0] == 0));
        }),
        ("matches after", |a| {
            a.matches = Some(|a, t| or_lie(a, t, t == TUNNEL && a.done()[0] == 1));
        }),
        ("matches another tunnel", |a| {
            a.matches = Some(|a, t| or_lie(a, t, t == SECOND && a.done()[0] == 1));
        }),
        ("matches none", |a| {
            a.matches = Some(|a, t| or_lie(a, t, t == MISSING));
        }),
        ("matches again", |a| {
            a.matches = Some(|a, t| or_lie(a, t, a.done()[0] == 2));
        }),
        ("matches refreshed", |a| {
            a.matches = Some(|a, t| or_lie(a, t, a.done()[..2] == [2, 1]));
        }),
        ("looking removed theirs beside ours", |a| {
            a.matches = Some(|a, t| looks_and_removes(a, t, a.is_blocked()));
        }),
        ("looking removed theirs", |a| {
            a.matches = Some(|a, t| looks_and_removes(a, t, !a.is_blocked()));
        }),
        // Remembered, not read.
        ("matches tampered", |a| {
            a.matches = Some(remembered);
        }),
        ("matches mended", |a| {
            a.matches = Some(|a, t| or_lie(a, t, a.done()[0] == 3));
        }),
        ("matches the one before", |a| {
            a.matches = Some(|a, t| or_lie(a, t, t == TUNNEL && a.done()[0] == 4));
        }),
        ("matches moved", |a| {
            a.matches = Some(|a, t| or_lie(a, t, t == SECOND && a.done()[0] == 4));
        }),
        ("matches beside theirs", |a| {
            a.matches = Some(|a, t| or_lie(a, t, a.theirs() && a.is_blocked()));
        }),
        ("matches unblocked", |a| {
            a.matches = Some(|a, t| or_lie(a, t, a.done()[..] == [5, 1, 4]));
        }),
        ("theirs counted as ours", |a| {
            a.matches = Some(|a, t| or_lie(a, t, a.theirs() && !a.is_blocked()));
        }),
        ("matches over an earlier run's", |a| {
            a.matches = Some(|a, t| or_lie(a, t, a.done()[0] == 6));
        }),
    ]);
}

/// The fake's answer, which takes somebody else's rules away when `removes`.
fn looks_and_removes(altered: &Altered, tunnel: &str, removes: bool) -> Verified {
    let answer = altered.fake.dns_block_matches(tunnel);
    if removes {
        altered.fake.set_foreign_block(false);
    }
    answer
}

/// The block the product installed last, whatever is in effect.
fn remembered(altered: &Altered, tunnel: &str) -> Verified {
    match altered.block_tunnel().as_deref() == Some(tunnel) {
        true => Verified::Yes,
        false => Verified::No,
    }
}

/// Runs `f` as if somebody else's rules were not there.
fn unseen(altered: &Altered, f: impl FnOnce() -> Result<()>) -> Result<()> {
    let theirs = altered.theirs();
    altered.fake.set_foreign_block(false);
    let outcome = f();
    altered.fake.set_foreign_block(theirs);
    outcome
}

#[test]
fn the_shared_dns_block_check_fails_a_wrong_outcome() {
    assert_each_fails(&[
        ("unblock with nothing blocked", |a| {
            a.unblock = Some(|a| match a.done()[0] {
                0 => Err(Error::NotFound),
                _ => a.fake.unblock_dns(),
            });
        }),
        ("possible", |a| {
            a.possible = Some(|_| Ok(DnsBlock::OtherPort))
        }),
        // Saying forwarded packets are not blocked where they are probed.
        ("possible", |a| {
            a.possible = Some(|_| Ok(DnsBlock::ForwardedNotBlocked))
        }),
        // Not saying it where the OS cannot block them.
        ("possible", |a| a.interfaces.forwarded = Err(NONE)),
        // Saying it, where forwarded DNS is blocked after all: the gap told
        // of must be seen.
        ("blocked", |a| {
            a.interfaces.forwarded = Err(NONE);
            a.possible = Some(|_| Ok(DnsBlock::ForwardedNotBlocked));
        }),
        // Saying it where only the machine cannot send them.
        ("possible", |a| {
            a.interfaces.forwarded = Err(machine("no VM", "by hand"));
            a.possible = Some(|_| Ok(DnsBlock::ForwardedNotBlocked));
        }),
        ("possible while blocked", |a| {
            a.possible = Some(|a| match a.is_blocked() {
                true => Ok(DnsBlock::ForwardedNotBlocked),
                false => a.fake.dns_block_possible(),
            });
        }),
        ("refresh without a block", |a| {
            a.refresh = Some(|a, t| match a.is_blocked() {
                true => a.fake.refresh_dns_block(t),
                false => Ok(()),
            });
        }),
        ("claim without a block", |a| {
            a.claim = Some(|a| match a.is_blocked() {
                true => Err(Error::NotFound),
                false => Ok(()),
            });
        }),
        ("claim without the catch-all", |a| {
            a.claim = Some(|a| match a.is_blocked() {
                true => Ok(()),
                false => Err(Error::NotFound),
            });
        }),
        ("block", |a| a.block = Some(|_, _| Err(Error::Unsupported))),
        ("block for no interface", |a| {
            a.block = Some(|a, t| match t {
                MISSING => Ok(()),
                _ => a.fake.block_dns(t),
            });
        }),
        ("a refused block", |a| {
            a.block = Some(|a, t| {
                let outcome = a.fake.block_dns(t);
                if t == MISSING {
                    a.fake.unblock_dns()?;
                }
                outcome
            });
        }),
        ("block again", |a| {
            a.block = Some(|a, t| match a.done()[0] {
                1 if t == TUNNEL => Err(Error::AlreadyExists),
                _ => a.fake.block_dns(t),
            });
        }),
        ("refresh", |a| {
            a.refresh = Some(|a, _| match a.is_blocked() {
                true => Err(Error::Unsupported),
                false => Err(Error::NotFound),
            });
        }),
        ("refresh another tunnel", |a| {
            a.refresh = Some(|a, _| match a.is_blocked() {
                true => Ok(()),
                false => Err(Error::NotFound),
            });
        }),
        ("mend", |a| {
            a.block = Some(|a, t| match a.done()[0] {
                2 => Err(Error::PermissionDenied),
                _ => a.fake.block_dns(t),
            });
        }),
        ("move", |a| {
            a.block = Some(|a, t| match a.done()[0] {
                3 => Err(Error::PermissionDenied),
                _ => a.fake.block_dns(t),
            });
        }),
        ("block beside theirs", |a| {
            a.block = Some(|a, t| unseen(a, || a.fake.block_dns(t)));
        }),
        ("refresh beside theirs", |a| {
            a.refresh = Some(|a, t| unseen(a, || a.fake.refresh_dns_block(t)));
        }),
        ("refused beside theirs", |a| {
            a.block = Some(|a, t| {
                let outcome = a.fake.block_dns(t);
                if outcome == Err(Error::AlreadyExists) {
                    a.fake.unblock_dns()?;
                }
                outcome
            });
            a.refresh = Some(|a, t| match a.theirs() {
                true => Err(Error::AlreadyExists),
                false => a.fake.refresh_dns_block(t),
            });
        }),
        ("unblock beside theirs", |a| {
            a.unblock = Some(|a| match a.theirs() {
                true => Err(Error::AlreadyExists),
                false => a.fake.unblock_dns(),
            });
        }),
        ("unblock removed theirs", |a| {
            a.unblock = Some(|a| {
                a.fake.set_foreign_block(false);
                a.fake.unblock_dns()
            });
        }),
        ("block after theirs", |a| {
            a.block = Some(|a, t| match a.done() {
                [4, 1, 2] if !a.theirs() => Err(Error::PermissionDenied),
                _ => a.fake.block_dns(t),
            });
        }),
        ("unblock", |a| {
            a.unblock = Some(|a| match a.done()[0] {
                5 => Err(Error::PermissionDenied),
                _ => a.fake.unblock_dns(),
            });
        }),
        ("unblock twice", |a| {
            a.unblock = Some(|a| match a.done()[0] > 0 && !a.is_blocked() {
                true => Err(Error::NotFound),
                false => a.fake.unblock_dns(),
            });
        }),
        ("block over theirs", |a| {
            a.block = Some(|a, t| match a.is_blocked() {
                true => a.fake.block_dns(t),
                false => unseen(a, || a.fake.block_dns(t)),
            });
        }),
        ("block removed theirs", |a| {
            a.block = Some(|a, t| {
                let outcome = a.fake.block_dns(t);
                if a.theirs() && !a.is_blocked() {
                    a.fake.set_foreign_block(false);
                }
                outcome
            });
        }),
        ("unblock an earlier run's", |a| {
            a.unblock = Some(|a| match a.block_tunnel().as_deref() {
                Some(OLD) => Err(Error::PermissionDenied),
                _ => a.fake.unblock_dns(),
            });
        }),
        ("block over an earlier run's", |a| {
            a.block = Some(|a, t| match a.block_tunnel().as_deref() {
                Some(OLD) => Err(Error::AlreadyExists),
                _ => a.fake.block_dns(t),
            });
        }),
        ("unblock at the end", |a| {
            a.unblock = Some(|a| match a.done()[0] {
                6 => Err(Error::PermissionDenied),
                _ => a.fake.unblock_dns(),
            });
        }),
    ]);
}

// Whole or not there, and read from what is in effect: a failure changes
// nothing, and what cannot be told is unknown.
#[test]
fn a_dns_block_that_fails_changes_nothing() {
    let fake = fake();
    let failed = Error::Failed("told to".to_string());
    fake.set_failure(Op::BlockDns, Some(failed.clone()));
    assert_eq!(fake.block_dns(TUNNEL), Err(failed.clone()));
    assert_eq!(fake.applied().dns_block, None);
    fake.set_failure(Op::BlockDns, None);
    fake.block_dns(TUNNEL).unwrap();
    for op in [Op::UnblockDns, Op::RefreshDnsBlock] {
        fake.set_failure(op, Some(failed.clone()));
    }
    assert_eq!(fake.unblock_dns(), Err(failed.clone()));
    assert_eq!(fake.refresh_dns_block(TUNNEL), Err(failed.clone()));
    assert!(!fake.leaves(PHYSICAL_INTERFACE, 53), "the block went");
    assert_eq!(fake.dns_block_matches(TUNNEL), Verified::Yes);

    fake.set_failure(Op::VerifyDnsBlock, Some(failed.clone()));
    assert_eq!(fake.dns_block_matches(TUNNEL), Verified::Unknown);
    assert_eq!(fake.dns_block_possible(), Ok(DnsBlock::Possible));
    fake.set_other_port(true);
    assert_eq!(fake.dns_block_possible(), Ok(DnsBlock::OtherPort));
    fake.set_failure(Op::DnsBlockPossible, Some(failed.clone()));
    assert_eq!(fake.dns_block_possible(), Err(failed));
}

#[test]
fn the_product_tunnel_is_let_through_whatever_its_type() {
    let fake = Fake::new();
    fake.block_dns(TUNNEL).unwrap();
    assert!(fake.leaves(TUNNEL, 53));
    assert!(!fake.leaves(SECOND, 53));
}

#[test]
fn a_dns_block_whose_tunnel_is_gone_does_not_match() {
    let fake = fake();
    fake.block_dns(TUNNEL).unwrap();
    fake.set_device(TUNNEL, false);
    assert_eq!(fake.dns_block_matches(TUNNEL), Verified::No);
    assert!(!fake.leaves(PHYSICAL_INTERFACE, 53), "the block went");
}

#[test]
fn announced_domains_are_claimed_under_the_block_and_unclaimed_before_it_goes() {
    let fake = fake();
    let physical = fake.capture_physical(GATEWAY).unwrap();
    let claim = || fake.claim_announced(&physical);
    fake.set_catch_all_dns(&[RESOLVER]).unwrap();
    assert_eq!(claim(), Err(Error::NotFound), "without a block");
    fake.block_dns(TUNNEL).unwrap();
    let failed = Error::Failed("told to".to_string());
    fake.set_failure(Op::ClaimAnnounced, Some(failed.clone()));
    assert_eq!(claim(), Err(failed));
    assert!(!fake.applied().announced_claimed);
    fake.set_failure(Op::ClaimAnnounced, None);
    assert_eq!(claim(), Ok(()));
    assert!(fake.applied().announced_claimed);

    assert_eq!(fake.unblock_dns(), Err(Error::InvalidInput));
    assert_eq!(fake.dns_block_matches(TUNNEL), Verified::Yes);
    fake.clear_catch_all_dns().unwrap();
    assert!(!fake.applied().announced_claimed);
    assert_eq!(fake.unblock_dns(), Ok(()));
}

#[test]
fn changing_the_split_dns_or_the_catch_all_drops_a_claim() {
    let split = SplitDns {
        resolvers: vec![RESOLVER],
        domains: vec!["dept.example".to_string()],
    };
    type Change = fn(&Fake, &SplitDns) -> Result<()>;
    let changes: [Change; 4] = [
        |fake, split| fake.set_split_dns(TUNNEL, split),
        |fake, _| fake.clear_split_dns(),
        |fake, _| fake.set_catch_all_dns(&[RESOLVER]),
        |fake, _| fake.clear_catch_all_dns(),
    ];
    for (n, change) in changes.into_iter().enumerate() {
        let fake = fake();
        let physical = fake.capture_physical(GATEWAY).unwrap();
        fake.block_dns(TUNNEL).unwrap();
        fake.set_catch_all_dns(&[RESOLVER]).unwrap();
        fake.claim_announced(&physical).unwrap();
        change(&fake, &split).unwrap();
        assert!(!fake.applied().announced_claimed, "change {n}");
    }
}
