//! Tests of full mode's DNS block, with packets: what leaves by each
//! interface is read from the devices the tests hold. Each runs as root in
//! a network namespace of its own (see `full_tunnel_tests.rs`), and shows
//! first that the same packets leave without the block.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use rustix::net::{AddressFamily, SendFlags, SocketFlags, SocketType, socket_with};

use super::dns::LinuxDns;
use super::dns_block::{
    Block, TABLE, bare_table, delete, delete_all, delete_table, is_there_unowned, make_dormant,
    one_more_rule, remake_chain, send,
};
use super::full_tunnel_tests::{WIRE, give_ipv6, namespace, tunnel};
use super::netlink::{self, Socket};
use super::routes_tests::{Tun, as_root_in, ip_ok, say};
use crate::suite::{self, BlockInterfaces, BlockWorld, Missing, Probe};
use crate::{Dns, Error, PhysicalNetwork, Verified};

/// Names the process the crash test kills.
const CRASH: &str = "UBC_VPN_DNS_BLOCK_CRASH";
/// How long a packet that leaves may take to be seen.
const SEEN: Duration = Duration::from_millis(60);
/// Not a resolver's user on any system, so only the tests' own programs.
const NOBODY: u32 = 65_534;

fn as_root(name: &str, test: &str, body: impl FnOnce()) {
    as_root_in(module_path!(), name, test, body);
}

fn block() -> Block {
    Block::new(|| Ok(NOBODY))
}

/// The product's DNS, for tunnels no test of resolved's sees: here only the
/// block is asked for, and resolved is in another network namespace.
fn linux_dns() -> LinuxDns {
    LinuxDns::with("uvn-none", block())
}

/// What a device is sent, seen as the kernel hands it over (a packet socket).
///
/// It is before the device's own work, so what an IPsec interface with no
/// keys, or a bridge with no ports, would throw away is seen as well.
struct Capture(OwnedFd);

impl Capture {
    fn new(name: &str) -> Self {
        let links = netlink::links().expect("the links");
        let link = links.iter().find(|link| link.name == name);
        let index = link.expect("a device").index;
        let every = u16::try_from(libc::ETH_P_ALL).expect("fits").to_be();
        let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: the call takes no pointers.
        let fd = unsafe { libc::socket(libc::AF_PACKET, kind, i32::from(every)) };
        assert!(fd >= 0, "a packet socket: {}", io::Error::last_os_error());
        // SAFETY: the kernel just gave this descriptor, and nothing else has
        // it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: the structure is plain numbers, for which zero is valid.
        let mut to: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        to.sll_family = u16::try_from(libc::AF_PACKET).expect("fits");
        to.sll_protocol = every;
        to.sll_ifindex = i32::try_from(index).expect("fits");
        let len = libc::socklen_t::try_from(size_of_val(&to)).expect("fits");
        // SAFETY: `to` is a live `sockaddr_ll` of the length given, and `fd`
        // is open.
        let status = unsafe { libc::bind(fd.as_raw_fd(), (&raw const to).cast(), len) };
        assert_eq!(status, 0, "bind: {}", io::Error::last_os_error());
        Self(fd)
    }

    /// The next packet the device was sent, if one is waiting.
    fn next(&self) -> Option<Vec<u8>> {
        loop {
            let mut packet = vec![0u8; 2048];
            // SAFETY: the structure is plain numbers, for which zero is valid.
            let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut len = libc::socklen_t::try_from(size_of_val(&from)).expect("fits");
            // SAFETY: the buffer and the address are live, writable and of the
            // lengths given, and the descriptor is open.
            let read = unsafe {
                libc::recvfrom(
                    self.0.as_raw_fd(),
                    packet.as_mut_ptr().cast(),
                    packet.len(),
                    0,
                    (&raw mut from).cast(),
                    &raw mut len,
                )
            };
            let Ok(read) = usize::try_from(read) else {
                let error = io::Error::last_os_error();
                let waiting = error.kind() == io::ErrorKind::WouldBlock;
                assert!(waiting, "read packets: {error}");
                return None;
            };
            if from.sll_pkttype == libc::PACKET_OUTGOING {
                packet.truncate(read);
                return Some(packet);
            }
        }
    }
}

/// A device, and the addresses that are reached only by it.
struct Net {
    name: String,
    capture: Capture,
    v4: IpAddr,
    v6: IpAddr,
    /// What keeps the device there, when the test opened it.
    _tun: Option<Tun>,
}

impl Net {
    fn new(name: &str, n: u8) -> Self {
        Self::on(name, Some(tunnel(name, n)), n)
    }

    /// An Ethernet device, as another network's.
    fn ethernet(name: &str, n: u8) -> Self {
        let tap = Tun::open_ethernet(name);
        Self::with_address(name, Some(tap), n)
    }

    /// The device `ip link add` makes when told `how`. It asks for no
    /// neighbours, so packets go to it at once.
    fn made(name: &str, how: &[&str], n: u8) -> Self {
        ip_ok(&[&["link", "add", name], how].concat());
        ip_ok(&["link", "set", "dev", name, "arp", "off"]);
        Self::with_address(name, None, n)
    }

    fn with_address(name: &str, tun: Option<Tun>, n: u8) -> Self {
        ip_ok(&["addr", "add", &format!("198.18.0.{n}/32"), "dev", name]);
        ip_ok(&["link", "set", "dev", name, "up"]);
        Self::on(name, tun, n)
    }

    fn on(name: &str, tun: Option<Tun>, n: u8) -> Self {
        let (v4, v6) = (format!("198.51.100.{n}"), format!("2001:db8:{n}::1"));
        ip_ok(&["-4", "route", "add", &v4, "dev", name]);
        ip_ok(&["-6", "route", "add", &v6, "dev", name]);
        Self {
            name: name.to_string(),
            capture: Capture::new(name),
            v4: v4.parse().expect("an address"),
            v6: v6.parse().expect("an address"),
            _tun: tun,
        }
    }

    fn address(&self, v6: bool) -> IpAddr {
        if v6 { self.v6 } else { self.v4 }
    }

    /// Whether a packet to `dest` is handed to the device within `wait`.
    fn sees(&self, dest: SocketAddr, tcp: bool, wait: Duration) -> bool {
        let until = Instant::now() + wait;
        loop {
            while let Some(packet) = self.capture.next() {
                if is_for(&packet, dest, tcp) {
                    return true;
                }
            }
            if Instant::now() >= until {
                return false;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn drain(&self) {
        while self.capture.next().is_some() {}
    }
}

/// Whether an IP packet goes to `dest`, by TCP or UDP.
fn is_for(packet: &[u8], dest: SocketAddr, tcp: bool) -> bool {
    let wanted = if tcp { 6 } else { 17 };
    let (protocol, address, header) = match (packet.first().map(|b| b >> 4), dest.ip()) {
        (Some(4), IpAddr::V4(v4)) if packet.len() >= 20 => (
            packet[9],
            packet[16..20] == v4.octets(),
            usize::from(packet[0] & 15) * 4,
        ),
        (Some(6), IpAddr::V6(v6)) if packet.len() >= 40 => {
            (packet[6], packet[24..40] == v6.octets(), 40)
        }
        _ => return false,
    };
    let port = packet.get(header + 2..header + 4);
    protocol == wanted && address && port == Some(&dest.port().to_be_bytes()[..])
}

/// Sends one packet to `dest`, which may be refused. It is sent before this
/// returns.
fn throw(dest: SocketAddr, tcp: bool) {
    if tcp {
        let family = if dest.is_ipv6() {
            AddressFamily::INET6
        } else {
            AddressFamily::INET
        };
        let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
        let socket = socket_with(family, SocketType::STREAM, flags, None).expect("a socket");
        // The connection's first packet is the one looked for. It may be
        // refused, and is never answered.
        let _ = rustix::net::connect(&socket, &dest);
        return;
    }
    let any = if dest.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(any).expect("a socket");
    // It may be refused, which the test sees as nothing leaving.
    let _ = socket.send_to(b"probe", dest);
}

/// Sends one packet to `dest` from a socket made as `user`, and says what
/// the socket answered. The packet is handed on before this returns: no
/// program is run and nothing waits on a clock. The socket is given back,
/// so that it is closed only once the caller has looked.
///
/// The block reads the sender's user from the socket, where it is fixed
/// when the socket is made: from the file-system user of the thread that
/// makes it. Only this thread's is changed, and it is set back at once.
fn throw_as(dest: SocketAddr, tcp: bool, user: u32) -> (OwnedFd, String) {
    let family = if dest.is_ipv6() {
        AddressFamily::INET6
    } else {
        AddressFamily::INET
    };
    let kind = if tcp {
        SocketType::STREAM
    } else {
        SocketType::DGRAM
    };
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    // SAFETY: the call takes a number and changes only this thread's
    // file-system user.
    unsafe { libc::setfsuid(user) };
    let made = socket_with(family, kind, flags, None);
    // SAFETY: as above, back to root's.
    unsafe { libc::setfsuid(0) };
    let socket = made.expect("a socket");
    // A connection's first packet is the one looked for: "in progress" is
    // what a connect that sent it says.
    let said = if tcp {
        rustix::net::connect(&socket, &dest)
    } else {
        rustix::net::sendto(&socket, b"probe", SendFlags::empty(), &dest).map(drop)
    };
    (socket, format!("{said:?}"))
}

/// Whether a packet reaches a listener on the loopback interface.
fn loops(v6: bool, tcp: bool, port: u16) -> bool {
    let ip: IpAddr = if v6 { "::1" } else { "127.0.0.1" }
        .parse()
        .expect("an address");
    let dest = SocketAddr::new(ip, port);
    if tcp {
        let _listener = TcpListener::bind(dest).expect("listen");
        return TcpStream::connect_timeout(&dest, SEEN).is_ok();
    }
    let socket = UdpSocket::bind(dest).expect("listen");
    socket.set_read_timeout(Some(SEEN)).expect("a timeout");
    throw(dest, false);
    socket.recv(&mut [0; 16]).is_ok()
}

/// A container's side of the machine: what is written to the device comes in
/// by it, and is forwarded.
struct Container(Tun);

impl Container {
    const V4: Ipv4Addr = Ipv4Addr::new(198, 18, 1, 2);
    const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xf, 0, 0, 0, 0, 2);

    fn new(name: &str) -> Self {
        let tun = Tun::open(name);
        ip_ok(&["link", "set", "dev", name, "up"]);
        ip_ok(&["-4", "route", "add", &Self::V4.to_string(), "dev", name]);
        ip_ok(&["-6", "route", "add", &Self::V6.to_string(), "dev", name]);
        for setting in ["ipv4/ip_forward", "ipv6/conf/all/forwarding"] {
            std::fs::write(format!("/proc/sys/net/{setting}"), "1").expect("forward");
        }
        Self(tun)
    }

    /// Sends one packet to `dest`, which the machine forwards or refuses.
    fn throw(&self, dest: SocketAddr, tcp: bool) {
        let port = dest.port().to_be_bytes();
        let mut body = [&[0x30, 0x39], &port[..]].concat();
        if tcp {
            // A connection's first packet: the numbers, 20 bytes long, SYN.
            body.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0xff, 0xff, 0, 0, 0, 0]);
        } else {
            body.extend([0, 13, 0, 0]);
            body.extend(b"probe");
        }
        let protocol = if tcp { 6 } else { 17 };
        let len = u16::try_from(body.len()).expect("short");
        let packet = match dest.ip() {
            IpAddr::V4(to) => {
                let total = (len + 20).to_be_bytes();
                let mut header = vec![0x45, 0, total[0], total[1], 0, 0, 0, 0, 64, protocol, 0, 0];
                header.extend(Self::V4.octets());
                header.extend(to.octets());
                let sum: u32 = header
                    .chunks(2)
                    .map(|pair| u32::from(pair[0]) << 8 | u32::from(pair[1]))
                    .sum();
                let sum = !u16::try_from(sum % 0xffff).expect("folded");
                header[10..12].copy_from_slice(&sum.to_be_bytes());
                header
            }
            IpAddr::V6(to) => {
                let len = len.to_be_bytes();
                let mut header = vec![0x60, 0, 0, 0, len[0], len[1], protocol, 64];
                header.extend(Self::V6.octets());
                header.extend(to.octets());
                header
            }
        };
        let packet = [packet, body].concat();
        let sent = rustix::io::write(&self.0.fd, &packet).expect("write");
        assert_eq!(sent, packet.len());
    }
}

/// Whether `probe` leaves, by the device it is for.
fn leaves(nets: &[&Net], container: Option<&Container>, probe: Probe<'_>) -> bool {
    if probe.interface == "lo" {
        return loops(probe.v6, probe.tcp, probe.port);
    }
    let net = nets.iter().find(|net| net.name == probe.interface);
    let net = net.expect("a device of the test's");
    let dest = SocketAddr::new(net.address(probe.v6), probe.port);
    net.drain();
    match container {
        Some(container) if probe.forwarded => container.throw(dest, probe.tcp),
        _ => throw(dest, probe.tcp),
    }
    net.sees(dest, probe.tcp, SEEN)
}

/// Whether one of the two DNS ports leaves by `net` over UDP and IPv4.
fn dns_leaves(net: &Net) -> bool {
    let sent = |port| {
        let dest = SocketAddr::new(net.v4, port);
        net.drain();
        throw(dest, false);
        net.sees(dest, false, SEEN)
    };
    let [plain, tls] = [53, 853].map(sent);
    assert_eq!(plain, tls, "one port of two");
    plain
}

/// The machine the shared check runs on, in a namespace of the test's.
struct World {
    nets: Vec<Net>,
    container: Container,
    dns: LinuxDns,
    stranger: Socket,
}

/// Another's table.
const NEIGHBOUR: &str = "uvt-neighbour";

impl BlockWorld for World {
    fn leaves(&self, probe: Probe<'_>) -> bool {
        let nets: Vec<&Net> = self.nets.iter().collect();
        leaves(&nets, Some(&self.container), probe)
    }

    fn leaving_during(&self, interface: &str, change: &mut dyn FnMut()) -> usize {
        let net = self.nets.iter().find(|net| net.name == interface);
        let net = net.expect("a device of the test's");
        let (v4, v6) = (SocketAddr::new(net.v4, 53), SocketAddr::new(net.v6, 53));
        net.drain();
        let (sent, stop) = (AtomicUsize::new(0), AtomicBool::new(false));
        let more = |count: usize| {
            let until = sent.load(Ordering::SeqCst) + count;
            let started = Instant::now();
            while sent.load(Ordering::SeqCst) < until {
                assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "nothing is sent"
                );
                thread::sleep(Duration::from_millis(1));
            }
        };
        // A packet socket holds only so much, so what left is counted
        // meanwhile. One sender and one counter are enough: the changes take
        // longer than a packet.
        thread::scope(|scope| {
            scope.spawn(|| {
                let sockets = ["0.0.0.0:0", "[::]:0"].map(|any| UdpSocket::bind(any).expect("one"));
                while !stop.load(Ordering::SeqCst) {
                    // Refused or not is for the capture to say.
                    let _ = sockets[0].send_to(b"probe", v4);
                    let _ = sockets[1].send_to(b"probe", v6);
                    sent.fetch_add(1, Ordering::SeqCst);
                }
            });
            let counter = scope.spawn(|| {
                let mut left = 0;
                loop {
                    let stopping = stop.load(Ordering::SeqCst);
                    while let Some(packet) = net.capture.next() {
                        left +=
                            usize::from(is_for(&packet, v4, false) || is_for(&packet, v6, false));
                        if left > MOST_COUNTED {
                            return left;
                        }
                    }
                    if stopping {
                        return left;
                    }
                }
            });
            let stopper = Stop(&stop);
            more(50);
            change();
            more(50);
            drop(stopper);
            counter.join().expect("the counter")
        })
    }

    fn put_theirs(&self, beside: bool) -> std::result::Result<(), Missing> {
        match send(&self.stranger, vec![bare_table(TABLE)]) {
            Ok(()) => Ok(()),
            // The owner's table is there, under the same name: older kernels
            // say it exists, newer ones that it is not theirs.
            Err(error)
                if beside && matches!(error.raw_os_error(), Some(libc::EEXIST | libc::EPERM)) =>
            {
                Err(Missing::Os(
                    "the kernel keeps others from an owned table's name",
                ))
            }
            Err(error) => panic!("put theirs, beside ours {beside}: {error}"),
        }
    }

    fn theirs_are_there(&self) -> bool {
        is_there_unowned(TABLE)
    }

    fn take_theirs(&self) {
        send(&self.stranger, vec![delete_table(TABLE)]).expect("take theirs away");
    }

    fn set_neighbour(&self, present: bool) {
        let request = match present {
            true => bare_table(NEIGHBOUR),
            false => delete_table(NEIGHBOUR),
        };
        send(&self.stranger, vec![request]).expect("the neighbour");
    }

    fn neighbour_is_there(&self) -> bool {
        is_there_unowned(NEIGHBOUR)
    }

    fn tamper(&self) {
        let more = vec![one_more_rule()];
        self.dns.block().as_owner(more).expect("tamper");
    }

    /// The kernel removes the table with the socket that a process held.
    fn leave_behind(&self) {
        let earlier = block();
        earlier.install("uvt-blk0").expect("an earlier run");
        assert!(!dns_leaves(&self.nets[2]), "the earlier run's block");
        drop(earlier);
    }
}

/// As many as show that packets leave. No more are counted.
const MOST_COUNTED: usize = 1000;

/// Says stop when it goes, so a failing test ends too.
struct Stop<'a>(&'a AtomicBool);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

// The shared rules, on the type the service uses, with packets: both ports,
// both protocols, both families, sent here and forwarded; every kind of
// interface; replaced, removed, and another's tables left alone.
#[test]
fn passes_the_shared_dns_block_check() {
    let test = "passes_the_shared_dns_block_check";
    as_root("dns block", test, || {
        let _wire = namespace();
        give_ipv6();
        let veth = ["type", "veth", "peer", "name", "uvt-peer"];
        let card = Net::made("uvt-blk2", &veth, 23);
        ip_ok(&["link", "set", "dev", "uvt-peer", "up"]);
        let nets = vec![
            Net::new("uvt-blk0", 21),
            Net::new("uvt-blk1", 22),
            card,
            Net::ethernet("uvt-blk3", 24),
            Net::made("uvt-blk4", &["link", WIRE, "type", "vlan", "id", "7"], 25),
            Net::made("uvt-blk5", &["type", "xfrm", "dev", WIRE, "if_id", "7"], 26),
            // Named as another VPN's tunnel.
            Net::made("tailscale0", &["type", "dummy"], 27),
            Net::made("uvt-blk7", &["type", "bridge"], 28),
        ];
        let world = World {
            nets,
            container: Container::new("uvt-blkc"),
            dns: linux_dns(),
            stranger: Socket::netfilter().expect("a socket"),
        };
        let interfaces = BlockInterfaces {
            tunnel: "uvt-blk0",
            second: "uvt-blk1",
            loopback: "lo",
            card: "uvt-blk2",
            layer2: Ok("uvt-blk3"),
            bridge: Ok("uvt-blk4"),
            ipsec: Ok("uvt-blk5"),
            lookalike: Ok("tailscale0"),
            unknown: Ok("uvt-blk7"),
            missing: "uvt-none",
            // The block's forward chain refuses them; the container sends
            // them.
            forwarded: Ok(()),
        };
        let physical = PhysicalNetwork {
            interface: WIRE.to_string(),
            next_hop: None,
            own_addresses: Vec::new(),
            on_link: Vec::new(),
            dns_servers: None,
        };
        suite::check_dns_block(&world.dns, &interfaces, &world, &physical);
    });
}

// Security rule: a block whose rules are all there but that looks at no
// packet does not match: its table made dormant, one chain off its hook, or
// one chain empty. Blocking again mends it. That the dormant table lets DNS
// out is shown, so the answer is about something.
#[test]
fn a_block_taken_off_its_hooks_does_not_match() {
    let test = "a_block_taken_off_its_hooks_does_not_match";
    as_root("dns block unhooked", test, || {
        let _wire = namespace();
        let (vpn, other) = (Net::new("uvt-unh0", 35), Net::ethernet("uvt-unh1", 36));
        let dns = linux_dns();
        let mend = |what: &str| {
            dns.block_dns(&vpn.name).expect(what);
            assert_eq!(dns.dns_block_matches(&vpn.name), Verified::Yes, "{what}");
            assert!(!dns_leaves(&other), "{what}: mended");
        };
        mend("to begin with");
        let owner = |batch| dns.block().as_owner(batch).expect("as the owner");
        // Newer kernels refuse to change an owned table's flags at all, even
        // for its owner, so there it cannot be made dormant.
        match dns.block().as_owner(vec![make_dormant()]) {
            Err(error) if error.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                say("KERNEL refuses to make an owned table dormant");
                assert_eq!(dns.dns_block_matches(&vpn.name), Verified::Yes, "kept");
            }
            made => {
                made.expect("as the owner");
                assert!(dns_leaves(&other), "the control: dormant");
                assert_eq!(dns.dns_block_matches(&vpn.name), Verified::No, "dormant");
                let refreshed = dns.refresh_dns_block(&vpn.name);
                assert_eq!(refreshed, Err(Error::NotFound), "dormant");
                mend("dormant");
            }
        }
        for chain in ["out", "forward", "last"] {
            for hooked in [false, true] {
                owner(remake_chain(chain, hooked));
                let matches = dns.dns_block_matches(&vpn.name);
                assert_eq!(matches, Verified::No, "{chain}, hooked {hooked}");
                mend(chain);
            }
        }
        dns.unblock_dns().expect("unblock");
    });
}

// Security rule: a TAP device made to say it has no link layer looks like a
// tunnel to the rules, so the block does not match while there is one.
#[test]
fn a_tap_device_said_to_be_a_tunnel_undoes_the_match() {
    let test = "a_tap_device_said_to_be_a_tunnel_undoes_the_match";
    as_root("dns block disguised", test, || {
        let _wire = namespace();
        let vpn = Net::new("uvt-dsg0", 37);
        let dns = linux_dns();
        dns.block_dns(&vpn.name).expect("block");
        assert_eq!(dns.dns_block_matches(&vpn.name), Verified::Yes);
        let tap = Tun::open_ethernet("uvt-dsg1");
        assert_eq!(
            dns.dns_block_matches(&vpn.name),
            Verified::Yes,
            "a TAP device"
        );
        tap.set_hardware(netlink::ARPHRD_NONE);
        assert_eq!(dns.dns_block_matches(&vpn.name), Verified::No, "disguised");
        drop(tap);
        assert_eq!(dns.dns_block_matches(&vpn.name), Verified::Yes, "gone");
        dns.unblock_dns().expect("unblock");
    });
}

// Security rule: a resolver on a port of its own gets nothing from
// resolved, whenever it was announced: its user is refused on every port
// outside the tunnel but for multicast, which is not unicast DNS. Others
// keep their own ports.
#[test]
fn the_resolvers_user_is_refused_on_every_port() {
    let test = "the_resolvers_user_is_refused_on_every_port";
    as_root("dns block resolver", test, || {
        let _wire = namespace();
        give_ipv6();
        let (vpn, other) = (Net::new("uvt-res0", 23), Net::ethernet("uvt-res1", 24));
        ip_ok(&["-4", "route", "add", "224.0.0.0/4", "dev", "uvt-res1"]);
        // Whether the device is handed the packet, and what the socket said.
        let reaches = |net: &Net, ip: IpAddr, tcp: bool, user: u32| {
            let dest = SocketAddr::new(ip, 5300);
            net.drain();
            let (_socket, said) = throw_as(dest, tcp, user);
            (
                net.sees(dest, tcp, SEEN),
                format!("{dest} tcp {tcp}: {said}"),
            )
        };
        let expect = |net: &Net, user, wanted: bool, what: &str| {
            let mut said = Vec::new();
            let seen = [net.v4, net.v6].map(|ip| {
                [false, true].map(|tcp| {
                    let (seen, answer) = reaches(net, ip, tcp, user);
                    said.push(answer);
                    seen
                })
            });
            assert_eq!(seen, [[wanted; 2]; 2], "{what}: {said:?}");
        };
        let group: IpAddr = "224.0.0.251".parse().expect("an address");
        expect(&other, NOBODY, true, "the control");

        let dns = block();
        dns.install(&vpn.name).expect("block");
        expect(&other, NOBODY, false, "the resolver's user");
        expect(&vpn, NOBODY, true, "by the tunnel");
        expect(&other, 0, true, "another user");
        let (seen, said) = reaches(&other, group, false, NOBODY);
        assert!(seen, "multicast: {said}");
        dns.remove().expect("unblock");
        expect(&other, NOBODY, true, "unblocked");
    });
}

// Security rule: a connection already open is refused as well, over TCP to
// 853 as a resolver's DNS over TLS is; and what is forwarded for another
// namespace, as a container's, is refused like what is sent here.
#[test]
fn open_connections_and_forwarded_queries_are_refused() {
    let test = "open_connections_and_forwarded_queries_are_refused";
    as_root("dns block open", test, || {
        let _wire = namespace();
        let (vpn, other) = (Net::new("uvt-opn0", 25), Net::ethernet("uvt-opn1", 26));
        ip_ok(&[
            "link", "add", "uvt-ve0", "type", "veth", "peer", "name", "uvt-ve1",
        ]);
        ip_ok(&["addr", "add", "203.0.114.1/24", "dev", "uvt-ve0"]);
        ip_ok(&["link", "set", "uvt-ve0", "up"]);
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("forward");

        // The other end, in a namespace of its own: a resolver that says
        // what it was sent, and a container that asks when told.
        let (tell, told) = mpsc::channel::<SocketAddr>();
        let (say_ready, ready) = mpsc::channel::<i32>();
        let (say_moved, moved) = mpsc::channel::<()>();
        let (say_up, up) = mpsc::channel::<()>();
        let (say_heard, heard) = mpsc::channel::<u8>();
        thread::spawn(move || {
            // SAFETY: the call takes no pointers and changes only this
            // thread's namespace.
            let status = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(status, 0, "unshare");
            let link = std::fs::read_link("/proc/thread-self").expect("this thread");
            let tid = link.file_name().expect("a number").to_string_lossy();
            let tid: i32 = tid.parse().expect("a number");
            say_ready.send(tid).expect("ready");
            moved.recv().expect("moved");
            ip_ok(&["addr", "add", "203.0.114.2/24", "dev", "uvt-ve1"]);
            ip_ok(&["link", "set", "uvt-ve1", "up"]);
            ip_ok(&["route", "add", "default", "via", "203.0.114.1"]);
            let listener = TcpListener::bind("203.0.114.2:853").expect("listen");
            say_up.send(()).expect("up");
            let (mut stream, _) = listener.accept().expect("accept");
            thread::spawn(move || {
                let mut byte = [0];
                while matches!(stream.read(&mut byte), Ok(1)) {
                    if say_heard.send(byte[0]).is_err() {
                        return;
                    }
                }
            });
            while let Ok(dest) = told.recv() {
                throw(dest, false);
            }
        });
        let tid = ready.recv().expect("ready").to_string();
        ip_ok(&["link", "set", "uvt-ve1", "netns", &tid]);
        say_moved.send(()).expect("moved");
        up.recv().expect("up");
        let resolver = "203.0.114.2:853".parse().expect("an address");
        let mut open =
            TcpStream::connect_timeout(&resolver, Duration::from_secs(5)).expect("connect");
        open.write_all(b"1").expect("write");
        let second = Duration::from_secs(1);
        assert_eq!(heard.recv_timeout(second * 5), Ok(b'1'), "the control");
        let query = SocketAddr::new(other.v4, 53);
        let forwarded = || {
            other.drain();
            tell.send(query).expect("tell");
            other.sees(query, false, second)
        };
        assert!(forwarded(), "the control, forwarded");

        let dns = block();
        dns.install(&vpn.name).expect("block");
        let _ = open.write_all(b"2");
        let after = heard.recv_timeout(second * 2);
        assert!(after.is_err(), "an open connection went on: {after:?}");
        assert!(!forwarded(), "a forwarded query left");
        dns.remove().expect("unblock");
        assert!(forwarded(), "forwarded, unblocked");
    });
}

// Security rule: nobody else can take the block away, by name or with
// everything; a program started meanwhile does not keep it; and one whose
// rules changed is no longer ours.
#[test]
fn only_its_owner_removes_the_block() {
    let test = "only_its_owner_removes_the_block";
    as_root("dns block owner", test, || {
        let _wire = namespace();
        let (vpn, other) = (Net::new("uvt-own0", 27), Net::ethernet("uvt-own1", 28));
        let probe = Probe {
            interface: "uvt-own1",
            forwarded: false,
            v6: false,
            tcp: false,
            port: 53,
        };
        let nets = [&vpn, &other];
        assert!(leaves(&nets, None, probe), "the control");
        let dns = block();
        dns.install(&vpn.name).expect("block");
        let stranger = Socket::netfilter().expect("a socket");
        assert!(send(&stranger, vec![delete()]).is_err(), "removed by name");
        let _ = send(&stranger, vec![delete_all()]);
        assert_eq!(dns.matches(&vpn.name), Verified::Yes);
        assert!(!leaves(&nets, None, probe), "removed by somebody else");

        let mut child = Command::new("sleep").arg("60").spawn().expect("a child");
        drop(dns);
        let left = leaves(&nets, None, probe);
        let _ = child.kill();
        let _ = child.wait();
        assert!(left, "a child kept the block");
    });
}

// Security rule: another VPN's tunnel is let through by the kernel's word
// for it, both its kind and its hardware type, judged for each packet, so
// also one made after the block. Every other kind of device is refused,
// whatever its name. A refused send fails with "not permitted", which no
// other device here causes: shown for each before the block.
#[test]
fn only_software_tunnels_are_let_through() {
    let test = "only_software_tunnels_are_let_through";
    as_root("dns block kinds", test, || {
        let _wire = namespace();
        give_ipv6();
        let vpn = Net::new("uvt-knd0", 31);
        let mut held = Vec::new();
        // Each device: what `ip link add` is told, and whether it passes.
        let kinds: [(&str, &[&str], bool); 12] = [
            ("wireguard", &["type", "wireguard"], true),
            ("veth", &["type", "veth", "peer", "name", "uvk-peer"], false),
            ("bridge", &["type", "bridge"], false),
            ("dummy", &["type", "dummy"], false),
            ("vlan", &["link", WIRE, "type", "vlan", "id", "7"], false),
            ("macvlan", &["link", WIRE, "type", "macvlan"], false),
            (
                "vxlan",
                &["type", "vxlan", "id", "7", "dev", WIRE, "dstport", "4789"],
                false,
            ),
            (
                "gre",
                &[
                    "type",
                    "gre",
                    "remote",
                    "203.0.113.9",
                    "local",
                    "203.0.113.2",
                ],
                false,
            ),
            (
                "ipip",
                &[
                    "type",
                    "ipip",
                    "remote",
                    "203.0.113.9",
                    "local",
                    "203.0.113.2",
                ],
                false,
            ),
            (
                "sit",
                &[
                    "type",
                    "sit",
                    "remote",
                    "203.0.113.9",
                    "local",
                    "203.0.113.2",
                ],
                false,
            ),
            ("xfrm", &["type", "xfrm", "dev", WIRE, "if_id", "7"], false),
            ("bond", &["type", "bond"], false),
        ];
        // Those every runner must have. Another that cannot be made there is
        // said, not counted as refused.
        let needed = ["wireguard", "veth", "bridge", "dummy", "vlan"];
        let mut devices: Vec<(String, bool)> = Vec::new();
        for (kind, how, passes) in kinds {
            let name = format!("uvk-{kind}");
            let made = Command::new("ip")
                .args(["link", "add", &name])
                .args(how)
                .output();
            let made = made.expect("run ip");
            if made.status.success() {
                devices.push((name, passes));
            } else {
                let why = String::from_utf8_lossy(&made.stderr).trim().to_string();
                say(&format!("KIND {kind} cannot be made here: {why}"));
                assert!(!needed.contains(&kind), "{kind}: {why}");
            }
        }
        held.push(Tun::open_ethernet("uvk-tap"));
        devices.push(("uvk-tap".to_string(), false));
        held.push(Tun::open("uvk-tun"));
        devices.push(("uvk-tun".to_string(), true));
        // A tunnel that became Ethernet, and a plain device named as one.
        held.push(Tun::open("uvk-turned"));
        held.last().expect("made").set_hardware(1);
        devices.push(("uvk-turned".to_string(), false));
        ip_ok(&["link", "add", "tailscale0", "type", "dummy"]);
        devices.push(("tailscale0".to_string(), false));
        ip_ok(&["link", "set", "dev", "uvk-dummy", "name", "wg0"]);
        devices.retain(|(name, _)| name != "uvk-dummy");
        devices.push(("wg0".to_string(), false));

        let route = |name: &str, n: usize| {
            ip_ok(&["link", "set", "dev", name, "up"]);
            ip_ok(&[
                "-4",
                "route",
                "replace",
                &format!("192.0.2.{n}"),
                "dev",
                name,
            ]);
        };
        for (n, (name, _)) in devices.iter().enumerate() {
            route(name, n + 1);
        }
        let refused = |n: usize| {
            [53u16, 853].map(|port| {
                let socket = UdpSocket::bind("0.0.0.0:0").expect("a socket");
                let sent = socket.send_to(b"probe", (format!("192.0.2.{n}").as_str(), port));
                sent.is_err_and(|e| e.raw_os_error() == Some(libc::EPERM))
            })
        };
        for (n, (name, _)) in devices.iter().enumerate() {
            assert_eq!(refused(n + 1), [false; 2], "{name}: the control");
        }
        let dns = block();
        dns.install(&vpn.name).expect("block");
        for (n, (name, passes)) in devices.iter().enumerate() {
            assert_eq!(refused(n + 1), [!passes; 2], "{name}");
        }
        // Made while blocked.
        let late = [
            (Tun::open("uvk-late0"), true),
            (Tun::open_ethernet("uvk-late1"), false),
        ];
        for (n, (tun, passes)) in late.iter().enumerate() {
            route(&tun.name, 100 + n);
            assert_eq!(refused(100 + n), [!passes; 2], "{}", tun.name);
        }
        dns.remove().expect("unblock");
        let ran: Vec<&str> = devices.iter().map(|(name, _)| name.as_str()).collect();
        say(&format!("KINDS tried: {}", ran.join(" ")));
    });
}

// Another VPN's resolver on its own tunnel is reached, while the same
// program's queries by the network are not: a stand-in for a VPN that
// answers its own names and asks the network's resolver for the rest.
#[test]
fn another_vpns_own_resolver_is_reached_and_its_upstream_is_not() {
    let test = "another_vpns_own_resolver_is_reached_and_its_upstream_is_not";
    as_root("dns block other vpn", test, || {
        let _wire = namespace();
        give_ipv6();
        let (vpn, theirs) = (Net::new("uvt-oth0", 32), Net::new("uvt-oth1", 33));
        let network = Net::ethernet("uvt-oth2", 34);
        let nets = [&vpn, &theirs, &network];
        let all = |interface: &'static str| {
            let mut seen = Vec::new();
            for (v6, tcp) in [(false, false), (false, true), (true, false), (true, true)] {
                for port in crate::DNS_PORTS {
                    seen.push(leaves(
                        &nets,
                        None,
                        Probe {
                            interface,
                            forwarded: false,
                            v6,
                            tcp,
                            port,
                        },
                    ));
                }
            }
            seen
        };
        assert_eq!(all("uvt-oth2"), [true; 8], "the control");
        let dns = block();
        dns.install(&vpn.name).expect("block");
        assert_eq!(all("uvt-oth1"), [true; 8], "the other VPN's resolver");
        assert_eq!(all("uvt-oth0"), [true; 8], "ours");
        assert_eq!(all("uvt-oth2"), [false; 8], "its upstream by the network");
        // The same address, routed by the network instead: the way decides.
        let v4 = theirs.v4.to_string();
        ip_ok(&["-4", "route", "replace", &v4, "dev", "uvt-oth2"]);
        let moved = SocketAddr::new(theirs.v4, 53);
        network.drain();
        throw(moved, false);
        assert!(!network.sees(moved, false, SEEN), "by the network");
        dns.remove().expect("unblock");
        throw(moved, false);
        assert!(network.sees(moved, false, SEEN), "the control, unblocked");
    });
}

/// The process the crash test kills. It does nothing unless that test
/// started it.
#[test]
fn dns_block_crash_child() {
    if std::env::var_os(CRASH).is_none() {
        return;
    }
    let tun = tunnel("uvt-bcr0", 29);
    let dns = block();
    dns.install(&tun.name).expect("block");
    say("CHILD ready");
    loop {
        thread::park();
    }
}

// What a crash does, measured: queries go on throughout, and the moments
// the block and the tunnel device went are reported, whichever came first.
// Both must go, and nothing may leave before the process is killed.
#[test]
fn a_crash_takes_the_block_and_the_tunnel_with_it() {
    let test = "a_crash_takes_the_block_and_the_tunnel_with_it";
    as_root("dns block crash", test, || {
        let _wire = namespace();
        let other = Net::ethernet("uvt-bcr1", 30);
        let dest = SocketAddr::new(other.v4, 53);
        for round in 0..20 {
            let module = module_path!();
            let local = module.split_once("::").map_or(module, |(_, rest)| rest);
            let name = format!("{local}::dns_block_crash_child");
            let mut child = Command::new(std::env::current_exe().expect("this program"))
                .args(["--exact", &name, "--nocapture", "--test-threads=1"])
                .env(CRASH, "1")
                .env_remove("UBC_VPN_ROUTES_TEST")
                .stderr(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .expect("start the child");
            let output = BufReader::new(child.stderr.take().expect("its output"));
            let mut lines = output.lines().map_while(std::io::Result::ok);
            assert!(lines.any(|line| line.contains("CHILD ready")), "no child");
            other.drain();
            for _ in 0..50 {
                throw(dest, false);
                let early = other.sees(dest, false, Duration::from_millis(1));
                assert!(!early, "round {round}: a query left before the crash");
            }
            let present = || {
                let links = netlink::links().expect("the links");
                links.iter().any(|link| link.name == "uvt-bcr0")
            };
            child.kill().expect("kill");
            let started = Instant::now();
            let (mut block_gone, mut tunnel_gone) = (None, None);
            while (block_gone.is_none() || tunnel_gone.is_none())
                && started.elapsed() < Duration::from_secs(5)
            {
                if tunnel_gone.is_none() && !present() {
                    tunnel_gone = Some(started.elapsed());
                }
                throw(dest, false);
                if block_gone.is_none() && other.sees(dest, false, Duration::ZERO) {
                    block_gone = Some(started.elapsed());
                }
            }
            child.wait().expect("wait");
            say(&format!(
                "CRASH round {round}: block gone after {block_gone:?}, tunnel after {tunnel_gone:?}"
            ));
            assert!(block_gone.is_some(), "the block outlived its process");
            assert!(tunnel_gone.is_some(), "the tunnel outlived its process");
        }
    });
}
