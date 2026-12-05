//! Split DNS against the real DNS client, with DNS servers of the test's own
//! on a Wintun adapter. Like the routing tests they need an elevated process
//! and the Wintun library, and are skipped without them unless CI requires
//! them.

use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::Win32::NetworkManagement::Dns::{
    DNS_QUERY_BYPASS_CACHE, DNS_QUERY_NO_HOSTS_FILE, DNS_TYPE_A, DnsFree, DnsFreeRecordList,
    DnsQuery_W,
};

use super::dns::{LOCAL, Lifetime, POLICY, Rule, WinDns, delete_rule_at, write_rule_at};
use super::routes::WinRoutes;
use super::routes_tests::{Cleanup, Outsider, ran, state_dir, turn, wintun};
use super::security::wide;
use crate::suite::{self, Foreign};
use crate::{Dns, Error, SplitDns, Verified};

/// The resolvers the shared suite names, which the test serves itself.
const SERVERS: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(192, 0, 2, 54)];

/// The names each server was asked for.
type Asked = Arc<Mutex<Vec<(Ipv4Addr, String)>>>;

/// A DNS server that answers every question "no such name" and notes it.
struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// The name in a DNS question, lower case and without the final dot.
fn question(packet: &[u8]) -> Option<String> {
    let mut labels = Vec::new();
    let mut at = 12;
    loop {
        let len = usize::from(*packet.get(at)?);
        if len == 0 {
            break;
        }
        labels
            .push(String::from_utf8_lossy(packet.get(at + 1..at + 1 + len)?).to_ascii_lowercase());
        at += 1 + len;
    }
    Some(labels.join("."))
}

impl Server {
    fn start(addr: Ipv4Addr, asked: Asked) -> Self {
        let socket = UdpSocket::bind((addr, 53)).expect("serve DNS on the test address");
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut packet = [0u8; 512];
            while !stopping.load(Ordering::SeqCst) {
                let Ok((len, from)) = socket.recv_from(&mut packet) else {
                    continue;
                };
                if len < 12 {
                    continue;
                }
                if let Some(name) = question(&packet[..len]) {
                    asked.lock().unwrap().push((addr, name));
                }
                // The same message back: a response, "no such name".
                let mut reply = packet[..len].to_vec();
                reply[2] |= 0x80;
                reply[3] = (reply[3] & 0xf0) | 0x03;
                let _ = socket.send_to(&reply, from);
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Asks the DNS client to look `name` up, past its cache, and reports which
/// of the test's servers it asked. Every other server is the machine's own
/// business; the answer itself does not matter.
fn resolvers_for(asked: &Asked, name: &str) -> Vec<Ipv4Addr> {
    asked.lock().unwrap().clear();
    let wide_name = wide(name);
    let mut results = std::ptr::null_mut();
    let options = DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_HOSTS_FILE;
    // SAFETY: the name is NUL-terminated, the result pointer is valid, and
    // the other optional arguments are null.
    let code = unsafe {
        DnsQuery_W(
            wide_name.as_ptr(),
            DNS_TYPE_A,
            options,
            std::ptr::null_mut(),
            &mut results,
            std::ptr::null_mut(),
        )
    };
    if code == 0 && !results.is_null() {
        // SAFETY: the list came from DnsQuery_W and is freed once.
        unsafe { DnsFree(results.cast(), DnsFreeRecordList) };
    }
    let asked = asked.lock().unwrap();
    let wanted = name.to_ascii_lowercase();
    let served = |server: &Ipv4Addr| {
        asked
            .iter()
            .any(|(at, name)| at == server && *name == wanted)
    };
    SERVERS.into_iter().filter(served).collect()
}

/// Removes, however a test ends, every rule a DNS test may have written,
/// and the group-policy table if the test made it.
struct DnsCleanup {
    /// Whether the group-policy table was there before the test. Then it is
    /// the machine's, not the test's, and is never removed, even empty.
    policy_table_was_there: bool,
}

impl DnsCleanup {
    fn new() -> Self {
        let there = super::dns::policy_rules_exist().expect("look for the policy table");
        Self {
            policy_table_was_there: there,
        }
    }

    /// For a test that makes the group-policy table itself: the machine
    /// must have none, so the test never takes the machine's for its own.
    fn without_policy_table() -> Self {
        let cleanup = Self::new();
        assert!(
            !cleanup.policy_table_was_there,
            "this test needs a machine with no group-policy name resolution table"
        );
        cleanup
    }

    /// Removes the group-policy table if it is empty and the test made it.
    fn remove_policy_table(&self) {
        if !self.policy_table_was_there {
            super::dns::delete_if_empty(POLICY).expect("remove the empty policy table");
        }
    }
}

const FOREIGN: &str = "{0D1E2F3A-4B5C-4D6E-8F70-81929A0B0C0D}";

impl Drop for DnsCleanup {
    fn drop(&mut self) {
        let _ = WinDns::new().clear_split_dns();
        let _ = delete_rule_at(POLICY, FOREIGN);
        let _ = delete_rule_at(LOCAL, FOREIGN);
        // A group-policy table left empty still makes Windows ignore every
        // local rule, so the table a test made goes too. One that was there
        // before the test, or has rules in it, is not the test's, and stays.
        if !self.policy_table_was_there {
            let _ = super::dns::delete_if_empty(POLICY);
        }
    }
}

// The shared rules, with the real DNS client: only the chosen domains and
// the names under them reach the chosen servers.
#[test]
fn passes_the_shared_dns_suite_with_servers_of_its_own() {
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let tunnel = "ubc-vpn-dns0";
    let dir = state_dir("dns");
    let _adapter = wintun.adapter(tunnel);
    let _routes = Cleanup(vec![dir]);
    let _rules = DnsCleanup::new();
    for server in SERVERS {
        Outsider.add_address(tunnel, server);
    }
    // Windows takes a moment to make a new address usable.
    std::thread::sleep(Duration::from_secs(3));
    let asked = Asked::default();
    let _servers = SERVERS.map(|server| Server::start(server, asked.clone()));
    suite::check_dns(&WinDns::new(), tunnel, &|name| resolvers_for(&asked, name));
    ran("dns");
}

fn chosen() -> SplitDns {
    SplitDns {
        resolvers: vec![SERVERS[0]],
        domains: vec!["suite.example".to_string()],
    }
}

// Security rule: with a group-policy table in place Windows ignores ours,
// so setting them would only look applied. It is refused, and nothing
// written. An empty table counts: Windows ignores local rules while it
// exists, rules in it or not.
#[test]
fn refuses_split_dns_while_group_policy_rules_exist() {
    let _turn = turn();
    let Some(_wintun) = wintun() else { return };
    let rules = DnsCleanup::without_policy_table();
    let theirs = Rule {
        names: vec![".policy.example".to_string()],
        servers: "192.0.2.99".to_string(),
    };
    let catch_all = [SERVERS[1]];
    write_rule_at(POLICY, FOREIGN, &theirs, None, Lifetime::Lasting).unwrap();
    assert_eq!(
        WinDns::new().set_split_dns("", &chosen()),
        Err(Error::Unsupported)
    );
    assert_eq!(WinDns::new().split_dns_matches(&chosen()), Verified::No);
    assert_eq!(
        WinDns::new().set_catch_all_dns(&catch_all),
        Err(Error::Unsupported),
        "catch-all under a policy table with rules"
    );
    // The table is empty now, and still there.
    delete_rule_at(POLICY, FOREIGN).unwrap();
    assert_eq!(
        WinDns::new().set_split_dns("", &chosen()),
        Err(Error::Unsupported),
        "set under an empty policy table"
    );
    assert_eq!(
        WinDns::new().set_catch_all_dns(&catch_all),
        Err(Error::Unsupported),
        "catch-all under an empty policy table"
    );
    let catch_all_key = super::dns::read_rule_at(LOCAL, super::dns::CATCH_ALL);
    assert_eq!(catch_all_key, Ok(None), "a refused catch-all wrote nothing");
    rules.remove_policy_table();
    WinDns::new()
        .set_split_dns("", &chosen())
        .expect("set once the policy is gone");
    assert_eq!(
        WinDns::new().split_dns_matches(&chosen()),
        Verified::Unobservable
    );
    WinDns::new()
        .set_catch_all_dns(&catch_all)
        .expect("catch-all once the policy is gone");
    assert_eq!(
        WinDns::new().catch_all_dns_matches(&catch_all),
        Verified::Unobservable
    );
    // An empty table appearing after the rules were set: not in effect.
    write_rule_at(POLICY, FOREIGN, &theirs, None, Lifetime::Lasting).unwrap();
    delete_rule_at(POLICY, FOREIGN).unwrap();
    assert_eq!(WinDns::new().split_dns_matches(&chosen()), Verified::No);
    assert_eq!(
        WinDns::new().catch_all_dns_matches(&catch_all),
        Verified::No,
        "catch-all check under an empty policy table"
    );
    ran("dns policy");
}

// What Windows does with an empty group-policy table, which the rule above
// relies on: a local rule written while it exists is not taken in, and the
// same rule written once it has gone is.
#[test]
fn an_empty_policy_table_hides_local_rules() {
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let tunnel = "ubc-vpn-gp0";
    let dir = state_dir("empty-policy");
    let _adapter = wintun.adapter(tunnel);
    let _routes = Cleanup(vec![dir]);
    let rules = DnsCleanup::without_policy_table();
    for server in SERVERS {
        Outsider.add_address(tunnel, server);
    }
    std::thread::sleep(Duration::from_secs(3));
    let asked = Asked::default();
    let _servers = SERVERS.map(|server| Server::start(server, asked.clone()));
    // An empty table, then our rule written past the refusal.
    let theirs = Rule {
        names: vec![".policy.example".to_string()],
        servers: "192.0.2.99".to_string(),
    };
    write_rule_at(POLICY, FOREIGN, &theirs, None, Lifetime::Lasting).unwrap();
    delete_rule_at(POLICY, FOREIGN).unwrap();
    let ours = super::dns::rules(&chosen()).unwrap();
    write_rule_at(
        LOCAL,
        super::dns::RULES[0],
        &ours[0],
        None,
        Lifetime::Lasting,
    )
    .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let hidden = resolvers_for(&asked, "host.suite.example");
    rules.remove_policy_table();
    // The DNS client reads the rules again when the local ones change, not
    // when the policy table goes: the same rule written again, now with no
    // table.
    delete_rule_at(LOCAL, super::dns::RULES[0]).unwrap();
    write_rule_at(
        LOCAL,
        super::dns::RULES[0],
        &ours[0],
        None,
        Lifetime::Lasting,
    )
    .unwrap();
    let started = std::time::Instant::now();
    let shown = loop {
        let shown = resolvers_for(&asked, "host.suite.example");
        if !shown.is_empty() || started.elapsed() > Duration::from_secs(15) {
            break shown;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    println!(
        "EMPTY-POLICY hidden={hidden:?} shown={shown:?} after {:?}",
        started.elapsed()
    );
    assert!(
        hidden.is_empty(),
        "a local rule was used under an empty policy table"
    );
    assert_eq!(shown, [SERVERS[0]]);
    ran("dns policy empty");
}

/// Whether `Get-DnsClientNrptPolicy -Effective` lists `namespace`.
fn effective_lists(namespace: &str) -> bool {
    let script = "Get-DnsClientNrptPolicy -Effective | ForEach-Object { $_.Namespace }";
    let done = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("powershell");
    String::from_utf8_lossy(&done.stdout)
        .lines()
        .any(|line| line.trim() == namespace)
}

/// How long until `effective_lists(namespace)` is `wanted`, up to a limit.
fn until_effective(namespace: &str, wanted: bool) -> Option<Duration> {
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(30) {
        if effective_lists(namespace) == wanted {
            return Some(started.elapsed());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

// A record, not a rule: whether Windows' "effective" rule table follows our
// keys, and how fast. It decides whether reading that table could one day
// replace the Unobservable answer.
#[test]
fn records_whether_the_effective_rule_table_follows_our_keys() {
    let _turn = turn();
    let Some(_wintun) = wintun() else { return };
    let _rules = DnsCleanup::new();
    let namespace = ".suite.example";
    let before = effective_lists(namespace);
    WinDns::new().set_split_dns("", &chosen()).unwrap();
    let appeared = until_effective(namespace, true);
    WinDns::new().clear_split_dns().unwrap();
    let removed = until_effective(namespace, false);
    println!("NRPT-EFFECTIVE before={before} appeared={appeared:?} removed={removed:?}");
    ran("dns effective");
}

// Security rule: another program's rule for one of our domains could send
// its names elsewhere, so the setting is not reported in effect.
#[test]
fn another_rule_for_our_domain_is_not_in_effect() {
    let _turn = turn();
    let Some(_wintun) = wintun() else { return };
    let _rules = DnsCleanup::new();
    WinDns::new().set_split_dns("", &chosen()).unwrap();
    assert_eq!(
        WinDns::new().split_dns_matches(&chosen()),
        Verified::Unobservable
    );
    let rule = |name: &str| Rule {
        names: vec![name.to_string()],
        servers: "192.0.2.99".to_string(),
    };
    // The same domain, written either way, and any name under it: the most
    // specific rule wins, so each takes names from our resolvers.
    for taken in [
        ".suite.example",
        "suite.example",
        ".host.suite.example",
        ".SUITE.example.",
    ] {
        write_rule_at(LOCAL, FOREIGN, &rule(taken), None, Lifetime::Lasting).unwrap();
        assert_eq!(
            WinDns::new().split_dns_matches(&chosen()),
            Verified::No,
            "{taken}"
        );
    }
    // A rule above ours, or beside it, takes nothing.
    for apart in [".example", ".notsuite.example"] {
        write_rule_at(LOCAL, FOREIGN, &rule(apart), None, Lifetime::Lasting).unwrap();
        assert_eq!(
            WinDns::new().split_dns_matches(&chosen()),
            Verified::Unobservable,
            "{apart}"
        );
    }
    let theirs = rule(".host.suite.example");
    write_rule_at(LOCAL, FOREIGN, &theirs, None, Lifetime::Lasting).unwrap();
    // Clearing ours leaves theirs alone.
    WinDns::new().clear_split_dns().unwrap();
    let still = super::dns::read_rule_at(LOCAL, FOREIGN).unwrap();
    assert_eq!(still.map(|rule| rule.names), Some(theirs.names));
    ran("dns foreign");
}

// Security rule: whoever makes one of our rule keys owns it, and somebody
// other than SYSTEM or Administrators could have made it first (on some
// systems a member of Network Configuration Operators can). Such a key is
// not taken as ours, and setting replaces it with one Administrators own.
// Here the key is owned by the test's own account, which is neither.
#[test]
fn a_rule_key_another_owner_made_first_is_not_ours() {
    let _turn = turn();
    let Some(_wintun) = wintun() else { return };
    let _rules = DnsCleanup::new();
    let ours = super::dns::rules(&chosen()).unwrap();
    let me = super::security::process_user().unwrap();
    let owner = format!("O:{me}");
    write_rule_at(
        LOCAL,
        super::dns::RULES[0],
        &ours[0],
        Some(&owner),
        Lifetime::Lasting,
    )
    .unwrap();
    assert_eq!(WinDns::new().split_dns_matches(&chosen()), Verified::No);
    WinDns::new().set_split_dns("", &chosen()).unwrap();
    assert_eq!(
        WinDns::new().split_dns_matches(&chosen()),
        Verified::Unobservable
    );
    ran("dns owner");
}

/// The error from making a lasting key `probe` under `path`, which Windows
/// refuses under a volatile key. A key it makes goes with the rule.
fn lasting_child_of(path: &str) -> u32 {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_READ, REG_OPTION_NON_VOLATILE, RegCloseKey, RegCreateKeyExW,
    };
    let path = wide(&format!(r"{path}\probe"));
    let mut key = std::ptr::null_mut();
    // SAFETY: the path is NUL-terminated, the optional pointers are null and
    // the out pointer is valid.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            std::ptr::null_mut(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if code == 0 {
        // SAFETY: the call succeeded, so the key is open and ours to close.
        unsafe { RegCloseKey(key) };
    }
    code
}

// Security rule: our rules last only until the machine restarts, so a
// service that never runs again, or is removed while a rule is set, cannot
// leave the machine's names going to the VPN's resolvers for good. A
// lasting key already under one of our identifiers is replaced too.
#[test]
fn our_rules_do_not_outlast_a_restart() {
    use windows_sys::Win32::Foundation::ERROR_CHILD_MUST_BE_VOLATILE;
    let _turn = turn();
    let Some(_wintun) = wintun() else { return };
    let _rules = DnsCleanup::new();
    let mut many = chosen();
    many.domains = (0..60).map(|n| format!("d{n}.suite.example")).collect();
    let ours = super::dns::rules(&many).unwrap();
    let first = super::dns::RULES[0];
    write_rule_at(LOCAL, first, &ours[0], None, Lifetime::Lasting).unwrap();
    assert_eq!(lasting_child_of(&format!(r"{LOCAL}\{first}")), 0);
    WinDns::new().set_split_dns("", &many).unwrap();
    assert_eq!(
        WinDns::new().split_dns_matches(&many),
        Verified::Unobservable
    );
    assert_eq!(ours.len(), 2);
    for id in &super::dns::RULES[..ours.len()] {
        assert_eq!(
            lasting_child_of(&format!(r"{LOCAL}\{id}")),
            ERROR_CHILD_MUST_BE_VOLATILE,
            "{id}"
        );
    }
    // The folder they are in lasts: anyone may still add a lasting rule.
    let theirs = Rule {
        names: vec![".elsewhere.example".to_string()],
        servers: "192.0.2.99".to_string(),
    };
    write_rule_at(LOCAL, FOREIGN, &theirs, None, Lifetime::Lasting).unwrap();
    ran("dns volatile");
}

// Full mode's catch-all, with the real DNS client, by the shared rules:
// names under the split domains still go to the split resolver, every other
// name to the catch-all's; another program's catch-all is reported and not
// fought; clearing the catch-all keeps the split DNS, and clearing the split
// DNS removes both. Then, as for the split rules, the catch-all's key does
// not outlast a restart.
#[test]
fn passes_the_shared_catch_all_dns_check() {
    use windows_sys::Win32::Foundation::ERROR_CHILD_MUST_BE_VOLATILE;
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let tunnel = "ubc-vpn-all0";
    let dir = state_dir("catch-all");
    let _adapter = wintun.adapter(tunnel);
    let _routes = Cleanup(vec![dir]);
    let _rules = DnsCleanup::new();
    for server in SERVERS {
        Outsider.add_address(tunnel, server);
    }
    std::thread::sleep(Duration::from_secs(3));
    let asked = Asked::default();
    let _servers = SERVERS.map(|server| Server::start(server, asked.clone()));
    let theirs = |present| {
        let rule = Rule {
            names: vec![".".to_string()],
            servers: "192.0.2.99".to_string(),
        };
        match present {
            true => write_rule_at(LOCAL, FOREIGN, &rule, None, Lifetime::Lasting).unwrap(),
            false => delete_rule_at(LOCAL, FOREIGN).unwrap(),
        }
    };
    suite::check_catch_all_dns(
        &WinDns::new(),
        tunnel,
        &|name| resolvers_for(&asked, name),
        &theirs,
    );

    let catch_all = super::dns::CATCH_ALL;
    assert_eq!(super::dns::read_rule_at(LOCAL, catch_all), Ok(None));
    WinDns::new().set_catch_all_dns(&[SERVERS[1]]).unwrap();
    let volatile = lasting_child_of(&format!(r"{LOCAL}\{catch_all}"));
    WinDns::new().clear_split_dns().unwrap();
    assert_eq!(volatile, ERROR_CHILD_MUST_BE_VOLATILE);
    assert_eq!(super::dns::read_rule_at(LOCAL, catch_all), Ok(None));
    ran("dns catch all");
}

// A change of routes and split DNS on a live connection, with the real DNS
// client, by the shared rules (#194): some tunnel routes go while the others
// stay, and split DNS is set again with other domains.
#[test]
fn passes_the_shared_live_route_change_check() {
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let tunnel = "ubc-vpn-live0";
    let dir = state_dir("live");
    let _adapter = wintun.adapter(tunnel);
    let _routes = Cleanup(vec![dir.clone()]);
    let _rules = DnsCleanup::new();
    // The tunnel keeps the servers' addresses: configuring it would remove
    // them, and the check does not need it.
    for server in SERVERS {
        Outsider.add_address(tunnel, server);
    }
    std::thread::sleep(Duration::from_secs(3));
    let asked = Asked::default();
    let _servers = SERVERS.map(|server| Server::start(server, asked.clone()));
    let routes = WinRoutes::unchecked(&dir);
    suite::check_live_route_change(&routes, &WinDns::new(), tunnel, &|name| {
        resolvers_for(&asked, name)
    });
    ran("live route change");
}

/// A route to `server` alone, by the interface and router of the route
/// Windows would take to it now, taken away when dropped.
struct HostRoute(windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2);

impl HostRoute {
    fn add(server: Ipv4Addr) -> Self {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            CreateIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
        };
        let best = super::routes::best_route(server).expect("a route to the server");
        // SAFETY: plain data for which all zeroes is valid; then initialised.
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        // SAFETY: the pointer is to a valid row.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = best.InterfaceLuid;
        row.NextHop = best.NextHop;
        row.DestinationPrefix.Prefix = super::routes::v4(server);
        row.DestinationPrefix.PrefixLength = 32;
        // SAFETY: the row is valid and initialised.
        super::routes::checked(unsafe { CreateIpForwardEntry2(&row) }).expect("add the route");
        Self(row)
    }
}

impl Drop for HostRoute {
    fn drop(&mut self) {
        use windows_sys::Win32::NetworkManagement::IpHelper::DeleteIpForwardEntry2;
        // SAFETY: the row is the one added.
        let _ = unsafe { DeleteIpForwardEntry2(&self.0) };
    }
}

// Security rule: Windows asks a server it knows over HTTPS, which the block
// does not see, so full mode is refused when another program's rule names
// one that a route around the halves reaches by the card.
#[test]
fn a_known_https_server_reached_by_the_card_refuses_the_block() {
    if std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted") {
        return println!("not on a GitHub-hosted runner");
    }
    let _turn = turn();
    let Some(_wintun) = wintun() else { return };
    let _rules = DnsCleanup::new();
    let server = Ipv4Addr::new(1, 1, 1, 1);
    let known = super::dns::known_servers().unwrap();
    assert!(known.contains(&server.into()), "{known:?}");
    let theirs = Rule {
        names: vec![".https.example".to_string()],
        servers: server.to_string(),
    };
    write_rule_at(LOCAL, FOREIGN, &theirs, None, Lifetime::Lasting).unwrap();
    let lists = super::dns::others_servers().unwrap();
    assert!(
        lists.iter().any(|list| list.contains("1.1.1.1")),
        "{lists:?}"
    );
    // Only the default route reaches it, which the halves beat.
    assert_eq!(
        WinDns::new().dns_block_possible(),
        Ok(crate::DnsBlock::Possible)
    );
    let route = HostRoute::add(server);
    assert_eq!(
        WinDns::new().dns_block_possible(),
        Ok(crate::DnsBlock::OtherPort)
    );
    drop(route);
    delete_rule_at(LOCAL, FOREIGN).unwrap();
    assert_eq!(
        WinDns::new().dns_block_possible(),
        Ok(crate::DnsBlock::Possible)
    );
    ran("dns block https");
}
