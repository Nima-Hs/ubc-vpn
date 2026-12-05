//! The shared check of full mode's DNS block, on real adapters on a
//! GitHub-hosted runner only (see `filter_engine_tests`).
//!
//! Wintun adapters of the test's own stand for every kind of interface: the
//! block is shown them as a network card, a TAP device and one of a type it
//! does not know, and packets are seen to leave by them or not.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::FWP_E_WRONG_SESSION;

use super::dns::WinDns;
use super::dns_block::{Found, Interface, PROVIDER, Session, System};
use super::filter_engine::{NEIGHBOUR_SUBLAYER, Others, Windows, number};
use super::filter_engine_tests::{adapters, address, is_for, leaves, on_runner};
use super::routes::luid;
use super::routes_tests::{ran, step, turn, wintun};
use super::security::os_error;
use super::wintun::drain;
use super::{hyperv_firewall, hyperv_rules};
use crate::suite::{BlockInterfaces, BlockWorld, Missing, Probe, check_dns_block};
use crate::{PhysicalNetwork, Result, lock};

const TUNNEL: &str = "ubc-vpn-blk0";
const SECOND: &str = "ubc-vpn-blk1";
const CARD: &str = "ubc-vpn-blk2";
const TAP: &str = "ubc-vpn-blk3";
const ODD: &str = "ubc-vpn-blk4";
const LOOPBACK: &str = "Loopback Pseudo-Interface 1";

/// Windows, with [`CARD`], [`TAP`] and [`ODD`] shown as what they stand for.
struct Posing;

impl System for Posing {
    fn interfaces(&self) -> Result<Vec<Interface>> {
        let mut all = Windows.interfaces()?;
        let (card, tap, odd) = (luid(CARD)?, luid(TAP)?, luid(ODD)?);
        for one in &mut all {
            // The IANA type, the NDIS medium and physical medium.
            let (kind, medium, physical_medium, is_physical) = match one.luid {
                // Ethernet, 802.3 and 802.3, hardware.
                luid if luid == card => (6, 0, 14, true),
                // Virtual, 802.3, unspecified: a TAP device.
                luid if luid == tap => (53, 0, 0, false),
                // A type of no known kind, carrying IP.
                luid if luid == odd => (9999, 19, 0, false),
                _ => continue,
            };
            *one = Interface {
                luid: one.luid,
                kind,
                medium,
                physical_medium,
                tunnel_type: 0,
                is_physical,
            };
        }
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

/// The runner, with somebody else's objects when the check asks for them.
#[derive(Default)]
struct Runner {
    theirs: Mutex<Option<Others>>,
    neighbour: Mutex<Option<Others>>,
}

/// Whether a packet to `port` on the loopback interface arrives.
fn by_loopback(v6: bool, tcp: bool, port: u16) -> bool {
    let ip = match v6 {
        true => IpAddr::V6(Ipv6Addr::LOCALHOST),
        false => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    let to = SocketAddr::new(ip, port);
    let wait = Duration::from_millis(400);
    if tcp {
        let _listener = TcpListener::bind(to).unwrap_or_else(|error| panic!("{to}: {error}"));
        return TcpStream::connect_timeout(&to, wait).is_ok();
    }
    let listener = UdpSocket::bind(to).unwrap_or_else(|error| panic!("{to}: {error}"));
    listener.set_read_timeout(Some(wait)).unwrap();
    let sender = UdpSocket::bind((ip, 0)).unwrap();
    let _ = sender.send_to(b"name", to);
    listener.recv_from(&mut [0; 64]).is_ok()
}

impl BlockWorld for Runner {
    fn leaves(&self, probe: Probe<'_>) -> bool {
        assert!(!probe.forwarded, "a runner cannot forward: {probe:?}");
        match probe.interface {
            LOOPBACK => by_loopback(probe.v6, probe.tcp, probe.port),
            adapter => leaves(adapter, probe.v6, probe.tcp, probe.port),
        }
    }

    fn leaving_during(&self, interface: &str, change: &mut dyn FnMut()) -> usize {
        let to = SocketAddr::new(address(interface, false, 9), 53);
        let socket = UdpSocket::bind((address(interface, false, 2), 0)).unwrap();
        drain(interface);
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    // A refusal while blocked does not matter.
                    let _ = socket.send_to(b"name", to);
                }
            });
            std::thread::sleep(Duration::from_millis(50));
            change();
            std::thread::sleep(Duration::from_millis(50));
            done.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(100));
        let packets = drain(interface);
        packets
            .iter()
            .filter(|one| is_for(one, to.ip(), to.port()))
            .count()
    }

    fn put_theirs(&self, beside: bool) -> std::result::Result<(), Missing> {
        let wrong_session = os_error(FWP_E_WRONG_SESSION.cast_unsigned());
        match Others::under_ours(beside) {
            Ok(theirs) => {
                *lock(&self.theirs) = Some(theirs);
                Ok(())
            }
            // Seen on a runner: the sublayer of a dynamic session takes no
            // filter of another session's.
            Err(error) if beside && error == wrong_session => Err(Missing::Os(
                "Windows refuses another session's filter in our session's sublayer",
            )),
            Err(error) => panic!("somebody else's objects: {error:?}"),
        }
    }

    fn theirs_are_there(&self) -> bool {
        let Some(theirs) = lock(&self.theirs).as_ref().map(|one| one.filter) else {
            return false;
        };
        let found = Windows.read().unwrap();
        found.filters.iter().any(|one| one.id == theirs)
    }

    fn take_theirs(&self) {
        lock(&self.theirs).take();
    }

    fn set_neighbour(&self, present: bool) {
        *lock(&self.neighbour) = present.then(|| Others::neighbour().expect("a neighbour"));
    }

    fn neighbour_is_there(&self) -> bool {
        let found = Windows.read().unwrap();
        let key = number(&NEIGHBOUR_SUBLAYER);
        found.sublayers.iter().any(|one| one.key == key)
    }

    fn tamper(&self) {
        let found = Windows.read().unwrap();
        let ours = found
            .filters
            .iter()
            .find(|one| one.provider == Some(PROVIDER));
        let id = ours.expect("a filter of ours").id;
        Others::delete(id).expect("deleting a filter of ours");
    }

    /// The Hyper-V rules are stored, so a process that died leaves them.
    /// Its filters went with its session.
    fn leave_behind(&self) {
        let remote = ["192.0.2.0/24".to_string()];
        hyperv_firewall::replace(&remote).expect("an earlier run's rules");
        let seen = hyperv_firewall::read().unwrap().unwrap();
        let ours = seen
            .rules
            .iter()
            .filter(|one| hyperv_rules::is_ours(&one.name));
        assert_eq!(ours.count(), 2, "an earlier run's rules");
    }
}

/// Security rule: full mode's DNS block passes the check every OS passes.
#[test]
fn the_dns_block_passes_the_shared_check() {
    if !on_runner() {
        return println!("not on a GitHub-hosted runner");
    }
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let _adapters = adapters(&wintun, &[TUNNEL, SECOND, CARD, TAP, ODD]);
    let tested = "only_a_software_layer_3_device_is_a_tunnel, with its types";
    let interfaces = BlockInterfaces {
        tunnel: TUNNEL,
        second: SECOND,
        loopback: LOOPBACK,
        card: CARD,
        layer2: Ok(TAP),
        bridge: Err(Missing::Machine {
            why: "a runner has one card, and bridging it would cut the runner off",
            tested,
        }),
        ipsec: Err(Missing::Machine {
            why: "Windows' own VPN has an interface only while connected, and a runner has no server",
            tested,
        }),
        lookalike: Err(Missing::Machine {
            why: "the card is itself a Wintun adapter named like our tunnels",
            tested: "this check, by the card",
        }),
        unknown: Ok(ODD),
        missing: "ubc-vpn-no-such0",
        forwarded: Err(Missing::Machine {
            why: "a GitHub-hosted runner cannot run a virtual machine or WSL 2",
            tested: "the_hyperv_rules_are_written_read_back_and_removed, which reads the rules in effect",
        }),
    };
    let physical = PhysicalNetwork {
        interface: CARD.to_string(),
        next_hop: None,
        own_addresses: vec![Ipv4Addr::new(198, 18, 3, 2)],
        on_link: Vec::new(),
        dns_servers: Some(Vec::new()),
    };
    step("check_dns_block");
    let dns = WinDns::with(Posing);
    check_dns_block(&dns, &interfaces, &Runner::default(), &physical);
    ran("dns block suite");
}
