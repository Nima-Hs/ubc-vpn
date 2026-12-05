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
fn on_runner() -> bool {
    std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted")
}

/// The network number of `adapter`, whose networks are 198.18.N.0/24 and
/// 2001:db8:N::/64.
fn network(adapter: &str) -> u8 {
    adapter.as_bytes()[adapter.len() - 1] - b'0' + 1
}

/// The address `host` in `adapter`'s network.
fn address(adapter: &str, v6: bool, host: u8) -> IpAddr {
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
fn adapters(wintun: &Wintun) -> Vec<super::wintun::Adapter<'_>> {
    let adapters = [TUNNEL, SECOND, HIDDEN].map(|name| {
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
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    for name in [TUNNEL, SECOND, HIDDEN] {
        for v6 in [false, true] {
            while UdpSocket::bind((address(name, v6, 2), 0)).is_err() {
                assert!(Instant::now() < deadline, "{name} has no address");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Vec::from(adapters)
}

/// Whether `packet` is for `port` at `to`.
fn is_for(packet: &[u8], to: IpAddr, port: u16) -> bool {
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
fn leaves(adapter: &str, v6: bool, tcp: bool, port: u16) -> bool {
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
    let _adapters = adapters(&wintun);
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
    let _adapters = adapters(&wintun);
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
    let _adapters = adapters(&wintun);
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
    assert_eq!(other.unblock_dns(), Ok(()));
    assert_eq!(other.dns_block_matches(TUNNEL), Verified::No);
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
    assert!(!before.iter().any(Interface::is_layer3_tunnel));
    let _adapters = adapters(&wintun);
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
