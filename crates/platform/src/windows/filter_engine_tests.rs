//! The DNS block on real adapters, on a GitHub-hosted runner only: they need
//! an elevated process, the Wintun library, and a machine with no VPN in use.
//!
//! Every packet goes to a Wintun adapter of the test's own, where the test
//! sees whether it left. One of them is kept out of the list of interfaces,
//! so the block takes it for one that is not a tunnel.

use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

use super::dns::{WinDns, known_servers};
use super::dns_block::{Block, Found, Interface, PROVIDER, SUBLAYER, Session, System};
use super::filter_engine::Windows;
use super::routes::luid;
use super::routes_tests::{ran, step, turn, wintun};
use super::wintun::{Wintun, drain};
use crate::{Dns, Error, Result, Verified};

const TUNNEL: &str = "ubc-vpn-dns0";
const SECOND: &str = "ubc-vpn-dns1";
const HIDDEN: &str = "ubc-vpn-dns2";

/// Windows without the interface [`HIDDEN`].
struct Hiding;

impl System for Hiding {
    fn interfaces(&self) -> Result<Vec<Interface>> {
        let mut all = Windows.interfaces()?;
        let hidden = luid(HIDDEN)?;
        all.retain(|one| one.luid != hidden);
        Ok(all)
    }

    fn luid(&self, name: &str) -> Result<u64> {
        Windows.luid(name)
    }

    fn open(&self) -> Result<Box<dyn Session>> {
        Windows.open()
    }

    fn read(&self) -> Result<Found> {
        Windows.read()
    }
}

/// Whether this may change the machine's filters. Elsewhere it is skipped.
pub(super) fn on_runner() -> bool {
    std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted")
}

/// The network number of `adapter`, whose networks are 198.18.N.0/24 and
/// 2001:db8:N::/64.
fn network(adapter: &str) -> u8 {
    adapter.as_bytes()[adapter.len() - 1] - b'0' + 1
}

/// The address `host` in `adapter`'s network.
pub(super) fn address(adapter: &str, v6: bool, host: u8) -> IpAddr {
    let number = network(adapter);
    let text = match v6 {
        true => format!("2001:db8:{number}::{host:x}"),
        false => format!("198.18.{number}.{host}"),
    };
    text.parse().unwrap()
}

fn netsh(arguments: &[&str]) {
    let done = Command::new("netsh").args(arguments).output().unwrap();
    assert!(done.status.success(), "netsh {arguments:?}: {done:?}");
}

/// Creates the adapters, each with an address of both families.
pub(super) fn adapters<'a>(wintun: &'a Wintun, names: &[&str]) -> Vec<super::wintun::Adapter<'a>> {
    let adapters: Vec<_> = names
        .iter()
        .map(|&name| {
            let adapter = wintun.adapter(name);
            let own = address(name, false, 2).to_string();
            let mask = "255.255.255.0";
            netsh(&[
                "interface",
                "ipv4",
                "add",
                "address",
                name,
                &own,
                mask,
                "store=active",
            ]);
            let own = format!("{}/64", address(name, true, 2));
            netsh(&[
                "interface",
                "ipv6",
                "add",
                "address",
                name,
                &own,
                "store=active",
            ]);
            adapter
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(20);
    for &name in names {
        for v6 in [false, true] {
            while UdpSocket::bind((address(name, v6, 2), 0)).is_err() {
                assert!(Instant::now() < deadline, "{name} has no address");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    adapters
}

/// Whether `packet` is for `port` at `to`.
pub(super) fn is_for(packet: &[u8], to: IpAddr, port: u16) -> bool {
    let (dest, ports): (&[u8], usize) = match to {
        IpAddr::V4(_) if packet.len() > 24 && packet[0] >> 4 == 4 => {
            (&packet[16..20], usize::from(packet[0] & 15) * 4)
        }
        IpAddr::V6(_) if packet.len() > 44 && packet[0] >> 4 == 6 => (&packet[24..40], 40),
        _ => return false,
    };
    let is_to = match to {
        IpAddr::V4(addr) => dest == addr.octets(),
        IpAddr::V6(addr) => dest == addr.octets(),
    };
    is_to && packet[ports + 2..].starts_with(&port.to_be_bytes())
}

/// Whether a packet for `to` is seen to leave by `adapter` once `send` ran.
fn seen(adapter: &str, to: SocketAddr, send: &dyn Fn()) -> bool {
    drain(adapter);
    send();
    let deadline = Instant::now() + Duration::from_millis(400);
    loop {
        let packets = drain(adapter);
        if packets.iter().any(|one| is_for(one, to.ip(), to.port())) {
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether a new connection to `port` is seen to leave by `adapter`.
pub(super) fn leaves(adapter: &str, v6: bool, tcp: bool, port: u16) -> bool {
    let to = SocketAddr::new(address(adapter, v6, 9), port);
    seen(adapter, to, &|| {
        // Whether the system reports a refusal does not matter here.
        if tcp {
            let _ = TcpStream::connect_timeout(&to, Duration::from_millis(100));
        } else {
            let socket = UdpSocket::bind((address(adapter, v6, 2), 0)).unwrap();
            let _ = socket.send_to(b"name", to);
        }
    })
}

/// Checks that packets to `ports` by `adapter` leave, or none do.
fn check(adapter: &str, ports: &[u16], wanted: bool, when: &str) {
    for port in ports.iter().copied() {
        for (v6, tcp) in [(false, false), (false, true), (true, false), (true, true)] {
            let what = format!("{when}: {adapter}, v6 {v6}, tcp {tcp}, port {port}");
            assert_eq!(leaves(adapter, v6, tcp, port), wanted, "{what}");
        }
    }
}

/// Security rule: DNS leaves by our tunnel and the other tunnels, and by
/// nothing else, in connections that were open before the block too.
#[test]
fn dns_leaves_by_tunnels_alone() {
    if !on_runner() {
        return println!("not on a GitHub-hosted runner");
    }
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let _adapters = adapters(&wintun, &[TUNNEL, SECOND, HIDDEN]);
    for name in [TUNNEL, SECOND, HIDDEN] {
        check(name, &[53, 853], true, "before");
    }
    let open = UdpSocket::bind((address(HIDDEN, false, 2), 0)).unwrap();
    let to = SocketAddr::new(address(HIDDEN, false, 9), 53);
    open.connect(to).unwrap();
    let send = || drop(open.send(b"name"));
    assert!(seen(HIDDEN, to, &send), "the open connection");

    step("block");
    let block = Block::new(Hiding);
    assert_eq!(block.set(TUNNEL), Ok(()));
    assert_eq!(block.matches(TUNNEL), Verified::Yes);
    assert_eq!(block.matches(SECOND), Verified::No);
    check(TUNNEL, &[53, 853], true, "blocked");
    check(SECOND, &[53, 853], true, "blocked");
    check(HIDDEN, &[53, 853], false, "blocked");
    check(HIDDEN, &[52, 54, 443, 852, 854], true, "blocked");
    assert!(!seen(HIDDEN, to, &send), "the open connection, blocked");

    step("replace, refresh and unblock");
    assert_eq!(block.set(SECOND), Ok(()));
    assert_eq!(block.matches(SECOND), Verified::Yes);
    assert_eq!(block.refresh(SECOND), Ok(()));
    check(HIDDEN, &[53], false, "moved");
    assert_eq!(block.clear(), Ok(()));
    check(HIDDEN, &[53], true, "unblocked");
    assert!(seen(HIDDEN, to, &send), "the open connection, unblocked");
    ran("dns block");
}

/// Security rule: with weak-host sending, an address of the tunnel must not
/// carry DNS out by another interface.
#[test]
fn a_tunnels_address_does_not_carry_dns_out_elsewhere() {
    if !on_runner() {
        return println!("not on a GitHub-hosted runner");
    }
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let _adapters = adapters(&wintun, &[TUNNEL, SECOND, HIDDEN]);
    for name in [TUNNEL, HIDDEN] {
        for family in ["ipv4", "ipv6"] {
            netsh(&[
                "interface",
                family,
                "set",
                "interface",
                name,
                "weakhostsend=enabled",
            ]);
        }
    }
    let weak = |v6: bool| {
        let socket = UdpSocket::bind((address(TUNNEL, v6, 2), 0)).unwrap();
        let to = SocketAddr::new(address(HIDDEN, v6, 9), 53);
        seen(HIDDEN, to, &|| drop(socket.send_to(b"name", to)))
    };
    let before = [false, true].map(weak);
    let block = Block::new(Hiding);
    assert_eq!(block.set(TUNNEL), Ok(()));
    let blocked = [false, true].map(weak);
    assert_eq!(before, [true, true], "weak-host sending does not work here");
    assert_eq!(blocked, [false, false]);
    ran("dns block weak host");
}

/// Security rule: the answer is what Windows has, and nothing of ours
/// outlives the session.
#[test]
fn what_is_blocked_is_read_back_and_goes_with_the_session() {
    if !on_runner() {
        return println!("not on a GitHub-hosted runner");
    }
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let _adapters = adapters(&wintun, &[TUNNEL, SECOND, HIDDEN]);
    let is_ours = |found: &Found| {
        found.has_provider
            || found.sublayers.iter().any(|one| one.key == SUBLAYER)
            || found
                .filters
                .iter()
                .any(|one| one.provider == Some(PROVIDER))
    };
    assert!(!is_ours(&Windows.read().unwrap()), "before");

    let dns = WinDns::new();
    assert_eq!(dns.unblock_dns(), Ok(()));
    assert_eq!(dns.dns_block_matches(TUNNEL), Verified::No);
    assert_eq!(dns.refresh_dns_block(TUNNEL), Err(Error::NotFound));
    assert_eq!(dns.block_dns("ubc-vpn-no-such0"), Err(Error::NotFound));
    assert_eq!(dns.block_dns(TUNNEL), Ok(()));
    assert_eq!(dns.dns_block_matches(TUNNEL), Verified::Yes);
    assert_eq!(dns.dns_block_matches("ubc-vpn-no-such0"), Verified::No);
    assert!(is_ours(&Windows.read().unwrap()), "blocked");

    // Another session, such as another program's, is told who is there.
    let other = WinDns::new();
    assert_eq!(other.block_dns(TUNNEL), Err(Error::AlreadyExists));
    // Unblocking leaves the filters of the session that holds them. The
    // Hyper-V rules are stored, not a session's, so it takes them, and a
    // refresh puts them back.
    assert_eq!(other.unblock_dns(), Ok(()));
    assert_eq!(other.dns_block_matches(TUNNEL), Verified::No);
    assert!(anything_ours(), "unblocked by another");
    assert_eq!(dns.refresh_dns_block(TUNNEL), Ok(()));
    assert_eq!(dns.dns_block_matches(TUNNEL), Verified::Yes);

    drop(dns);
    assert!(!is_ours(&Windows.read().unwrap()), "the session ended");
    assert_eq!(other.block_dns(TUNNEL), Ok(()));
    assert_eq!(other.unblock_dns(), Ok(()));
    assert!(!is_ours(&Windows.read().unwrap()), "unblocked");
    ran("dns block session");
}

/// A Wintun adapter's own description is what the rule for a tunnel asks for,
/// and the runner's card is not a tunnel.
#[test]
fn a_wintun_adapter_is_a_layer_3_tunnel_and_the_rest_are_not() {
    if !on_runner() {
        return println!("not on a GitHub-hosted runner");
    }
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let before = Windows.interfaces().unwrap();
    println!("interfaces: {before:?}");
    // Another test's Wintun adapters may be there, made by a process of its
    // own or still going away, so the runner's card is found by its default
    // route.
    let tunnels: Vec<&Interface> = before.iter().filter(|one| one.is_layer3_tunnel()).collect();
    println!("layer-3 tunnels already there: {tunnels:?}");
    let table = super::routes::networks().unwrap();
    let cards: Vec<u64> = table
        .iter()
        .filter(|one| one.prefix_len == 0)
        .map(|one| one.interface)
        .collect();
    assert!(!cards.is_empty(), "no default route");
    for card in &cards {
        let found = before.iter().find(|one| one.luid == *card);
        let found = found.unwrap_or_else(|| panic!("no interface {card}"));
        assert!(!found.is_layer3_tunnel(), "the card: {found:?}");
    }
    let _adapters = adapters(&wintun, &[TUNNEL, SECOND, HIDDEN]);
    let ours = luid(TUNNEL).unwrap();
    let after = Windows.interfaces().unwrap();
    let found = after.iter().find(|one| one.luid == ours).unwrap();
    assert!(found.is_layer3_tunnel(), "{found:?}");

    // What a runner has at the layers where a hard permit would count.
    let found = Windows.read().unwrap();
    for one in &found.filters {
        let is_heavy = |layer: &&super::dns_block::FoundSublayer| layer.key == one.sublayer;
        let weight = found.sublayers.iter().find(is_heavy).map(|one| one.weight);
        println!("filter in a sublayer of weight {weight:?}: {one:x?}");
    }
    ran("dns block interfaces");
}

/// Windows keeps the servers it knows to answer over HTTPS where we read
/// them. Microsoft does not document the key, only the list.
#[test]
fn the_known_https_servers_are_where_we_look() {
    if !on_runner() {
        return println!("not on a GitHub-hosted runner");
    }
    let known = known_servers().unwrap();
    println!("servers known to answer over HTTPS: {known:?}");
    assert!(known.contains(&"1.1.1.1".parse().unwrap()));
    assert!(WinDns::new().dns_block_possible().is_ok());
    ran("dns block known servers");
}

/// Security rule: the Hyper-V rules for forwarded DNS are written, read back
/// as in effect, mended when changed, and removed. No VM runs here, so what
/// they block is checked by hand (see `docs/architecture.md`).
#[test]
fn the_hyperv_rules_are_written_read_back_and_removed() {
    use super::hyperv_firewall;
    use super::hyperv_rules::{NAMESPACE, RULE_CLASS, is_ours, plan, rule_name};
    use super::management::Management;
    if !on_runner() {
        return println!("not on a GitHub-hosted runner");
    }
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let _adapters = adapters(&wintun, &[TUNNEL, SECOND, HIDDEN]);
    let seen = hyperv_firewall::read().unwrap();
    println!("Hyper-V firewall: {seen:?}");
    let Some(seen) = seen else {
        panic!("this runner has no Hyper-V firewall");
    };
    assert!(!seen.rules.iter().any(|one| is_ours(&one.name)), "before");
    let ours = || {
        let seen = hyperv_firewall::read().unwrap().unwrap();
        seen.rules
            .into_iter()
            .filter(|one| is_ours(&one.name))
            .count()
    };

    let dns = WinDns::new();
    assert_eq!(dns.block_dns(TUNNEL), Ok(()));
    assert_eq!(dns.dns_block_matches(TUNNEL), Verified::Yes);
    // HIDDEN is a tunnel to Windows, so the card's networks are what is
    // blocked; the runner has at least one.
    assert_eq!(ours(), 2, "blocked");
    assert_eq!(hyperv_firewall::remove(), Ok(()));
    assert_eq!(dns.dns_block_matches(TUNNEL), Verified::No);
    assert_eq!(dns.refresh_dns_block(TUNNEL), Ok(()));
    assert_eq!(dns.dns_block_matches(TUNNEL), Verified::Yes);
    // Replacing writes the other generation before the first goes.
    assert_eq!(dns.block_dns(TUNNEL), Ok(()));
    assert_eq!(dns.dns_block_matches(TUNNEL), Verified::Yes);
    assert_eq!(ours(), 2, "replaced");
    // A run that died between writing one generation and removing the
    // other leaves both; the next replace still succeeds.
    let mut management = Management::open().unwrap();
    let other: Vec<String> = vec!["192.0.2.0/24".into()];
    for one in plan('a', &other).into_iter().chain(plan('b', &other)) {
        match management.create(NAMESPACE, RULE_CLASS, &hyperv_firewall::fields(&one)) {
            Ok(()) | Err(Error::AlreadyExists) => {}
            Err(error) => panic!("leftover {}: {error:?}", one.name),
        }
    }
    assert_eq!(ours(), 4, "leftovers");
    assert_eq!(dns.block_dns(TUNNEL), Ok(()));
    assert_eq!(dns.dns_block_matches(TUNNEL), Verified::Yes);
    assert_eq!(ours(), 2, "after leftovers");
    // Other programs' rules stay: one named apart, and one with our start
    // after its first character.
    let foreign = [
        "{0A1B2C3D-0000-4000-8000-00000000BEEF}-dns".to_string(),
        format!("x{}", rule_name('a', "TCP")),
    ];
    for name in &foreign {
        let mut rule = plan('a', &other).remove(0);
        rule.name = name.clone();
        let created = management.create(NAMESPACE, RULE_CLASS, &hyperv_firewall::fields(&rule));
        assert_eq!(created, Ok(()), "{name}");
    }
    let names = || {
        let seen = hyperv_firewall::read().unwrap().unwrap();
        seen.rules
            .into_iter()
            .map(|one| one.name)
            .collect::<Vec<_>>()
    };
    assert_eq!(dns.unblock_dns(), Ok(()));
    assert_eq!(ours(), 0, "unblocked");
    assert_eq!(hyperv_firewall::remove(), Ok(()));
    let left = names();
    let is_foreign = |name: &str| foreign.iter().any(|one| one == name);
    management
        .delete(NAMESPACE, RULE_CLASS, "InstanceID", &is_foreign)
        .unwrap();
    for name in &foreign {
        assert!(left.contains(name), "{name} removed: {left:?}");
    }
    assert!(!names().iter().any(|name| is_foreign(name)), "cleaned up");
    ran("dns block hyperv");
}

/// Whether anything is under our identifiers.
fn anything_ours() -> bool {
    let found = Windows.read().unwrap();
    found.has_provider
        || found.sublayers.iter().any(|one| one.key == SUBLAYER)
        || found
            .filters
            .iter()
            .any(|one| one.provider == Some(PROVIDER))
}

/// An IPv4 UDP packet from port 53 of `from` to `to`, with no UDP checksum,
/// which IPv4 allows.
fn reply_from_a_server(from: IpAddr, to: SocketAddr) -> Vec<u8> {
    let (IpAddr::V4(from), IpAddr::V4(dest)) = (from, to.ip()) else {
        panic!("IPv4 only");
    };
    let payload = b"name";
    let total = u16::try_from(20 + 8 + payload.len()).unwrap();
    let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet.extend(from.octets());
    packet.extend(dest.octets());
    let sum = packet.chunks(2).fold(0u32, |sum, two| {
        sum + u32::from(u16::from_be_bytes([two[0], two[1]]))
    });
    let folded = (sum & 0xffff) + (sum >> 16);
    let checksum = !((folded & 0xffff) + (folded >> 16)) as u16;
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet.extend(53u16.to_be_bytes());
    packet.extend(to.port().to_be_bytes());
    packet.extend((total - 20).to_be_bytes());
    packet.extend([0, 0]);
    packet.extend(payload);
    packet
}

/// An inbound firewall rule of the test's own, removed when dropped.
struct Inbound(String);

impl Inbound {
    fn allow(port: u16) -> Self {
        let name = format!("name=ubc-vpn-test-dns-{port}");
        let port = format!("localport={port}");
        let rule = ["dir=in", "action=allow", "protocol=UDP", &port];
        netsh(
            &[
                &["advfirewall", "firewall", "add", "rule", &name][..],
                &rule,
            ]
            .concat(),
        );
        Self(name)
    }
}

impl Drop for Inbound {
    fn drop(&mut self) {
        let _ = Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", &self.0])
            .output();
    }
}

/// Whether a socket that a packet from a server's port 53 reached gets its
/// answer out: the flow began inbound, so no connection was authorized.
fn answer_leaves() -> bool {
    let socket = UdpSocket::bind((address(HIDDEN, false, 2), 0)).unwrap();
    let own = socket.local_addr().unwrap();
    let _rule = Inbound::allow(own.port());
    let server = address(HIDDEN, false, 9);
    super::wintun::inject(HIDDEN, &reply_from_a_server(server, own));
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buffer = [0; 64];
    let (_, from) = socket.recv_from(&mut buffer).expect("the packet came in");
    assert_eq!(from, SocketAddr::new(server, 53));
    seen(HIDDEN, from, &|| drop(socket.send_to(b"answer", from)))
}

/// Security rule: a flow that began inbound, for which no connection was
/// authorized, carries no DNS out either.
#[test]
fn a_flow_that_began_inbound_carries_no_dns_out() {
    if !on_runner() {
        return println!("not on a GitHub-hosted runner");
    }
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let _adapters = adapters(&wintun, &[TUNNEL, SECOND, HIDDEN]);
    assert!(answer_leaves(), "before");
    let block = Block::new(Hiding);
    assert_eq!(block.set(TUNNEL), Ok(()));
    assert!(!answer_leaves(), "blocked");
    assert_eq!(block.clear(), Ok(()));
    ran("dns block inbound");
}

/// The environment variable that makes [`holds_a_block_until_killed`] run.
const CHILD: &str = "UBC_VPN_TEST_DNS_BLOCK_CHILD";

/// For [`a_killed_process_leaves_nothing_behind`]: blocks, says so, and waits
/// to be killed. It does nothing in a run of the tests.
#[test]
fn holds_a_block_until_killed() {
    if std::env::var_os(CHILD).is_none() || !on_runner() {
        return;
    }
    let block = Block::new(Hiding);
    assert_eq!(block.set(TUNNEL), Ok(()));
    println!("BLOCKED");
    std::thread::sleep(Duration::from_secs(120));
}

/// The child process, killed when dropped.
struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Security rule: what a process that dies leaves is gone with it, so
/// there is nothing to remove at start-up.
#[test]
fn a_killed_process_leaves_nothing_behind() {
    use std::io::BufRead;
    if !on_runner() {
        return println!("not on a GitHub-hosted runner");
    }
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let _adapters = adapters(&wintun, &[TUNNEL, SECOND, HIDDEN]);
    let name = "os::filter_engine_tests::holds_a_block_until_killed";
    let mut child = Child(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let output = child.0.stdout.take().unwrap();
    let mut lines = std::io::BufReader::new(output).lines();
    // The harness writes "test <name> ... " before the test's own output.
    let blocked = lines.any(|line| line.is_ok_and(|line| line.trim_end().ends_with("BLOCKED")));
    assert!(blocked, "the child did not block");
    assert!(anything_ours(), "the child's block");
    check(HIDDEN, &[53], false, "the child's block");

    step("kill the child");
    drop(child);
    let deadline = Instant::now() + Duration::from_secs(10);
    while anything_ours() {
        assert!(Instant::now() < deadline, "the block outlived its process");
        std::thread::sleep(Duration::from_millis(100));
    }
    check(HIDDEN, &[53], true, "after the child");
    let dns = WinDns::new();
    assert_eq!(dns.unblock_dns(), Ok(()));
    assert_eq!(dns.block_dns(TUNNEL), Ok(()));
    assert_eq!(dns.unblock_dns(), Ok(()));
    ran("dns block killed");
}
