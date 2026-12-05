//! The shared DNS block check (`suite::check_dns_block`) on the platform's
//! own `MacDns`, against interfaces of every kind the test makes, on
//! GitHub's macOS runners. It needs root; CI requires its name, in
//! `.github/ran/platform-unix/macos/dns-block.txt`.
//!
//! A packet is seen to leave when `tcpdump` on its interface sees it: pf
//! judges a packet before the interface's capture point, so one it rejects
//! is never seen. Each packet has a source port of its own, by which it is
//! found. A forwarded one is written as an Ethernet frame onto one end of a
//! made-up pair, addressed to the other, and the kernel forwards it.

use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::dns::MacDns;
use super::pf::{self, TEST_ANCHOR};
use super::route_socket::{self, IOC_IN, ioc};
use super::routes::MacRoutes;
use super::routes_tests::{Cleanup, MADE, Utun, alone_as_root_in, ip, made, say, state_dir, utun};
use crate::suite::{BlockInterfaces, BlockWorld, Missing, Probe, check_dns_block};
use crate::{Routes, lock};

/// An anchor beside ours, with rules that block nothing.
const NEIGHBOUR: &str = "com.apple/io.github.nima-hs.ubc-vpn.test-neighbour";
/// Where the frames that are forwarded come from: a pair whose first end
/// the kernel forwards from, and whose second end the test writes onto.
const INGRESS: [&str; 2] = ["feth72", "feth73"];
/// The card: a made-up Ethernet pair; packets leave by the first end.
const CARD: [&str; 2] = ["feth74", "feth75"];
/// A VLAN on a made-up pair. Not a bridge: macOS 15's `ndp` sets no
/// neighbour on one, and pf treats both alike.
const BRIDGE: &str = "vlan70";
/// The pair the VLAN is on; what it sends arrives at the second end.
const MEMBER: [&str; 2] = ["feth76", "feth77"];
/// No interface has this name.
const MISSING: &str = "feth79";
/// The hardware address the test's made-up neighbours have.
const NEIGHBOUR_MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];

/// The first source port the probes use; each takes the next.
static NEXT_PORT: AtomicU16 = AtomicU16::new(20_000);

fn next_port() -> u16 {
    NEXT_PORT.fetch_add(1, Ordering::SeqCst)
}

/// Runs a tool that must succeed.
fn system(program: &str, args: &[&str]) {
    let status = Command::new(program).args(args).status().expect(program);
    assert!(status.success(), "{program} {args:?}: {status}");
}

fn ifconfig(args: &[&str]) {
    system("/sbin/ifconfig", args);
}

/// Makes an interface with `ifconfig create`, for this test alone.
fn create(name: &str) {
    ifconfig(&[name, "create"]);
    lock(&MADE).push(name.to_string());
}

/// The interfaces the test made, destroyed when dropped, and the
/// forwarding switches as they were.
struct Undo {
    names: Vec<String>,
    forwarding: [String; 2],
}

const FORWARDING: [&str; 2] = ["net.inet.ip.forwarding", "net.inet6.ip6.forwarding"];

fn sysctl(name: &str) -> String {
    let out = Command::new("/usr/sbin/sysctl").args(["-n", name]).output();
    String::from_utf8_lossy(&out.expect("sysctl").stdout)
        .trim()
        .to_string()
}

impl Drop for Undo {
    fn drop(&mut self) {
        let flush = ["-a", NEIGHBOUR, "-F", "rules"];
        let _ = Command::new("/sbin/pfctl").args(flush).status();
        for name in self.names.iter().rev() {
            let _ = Command::new("/sbin/ifconfig")
                .args([name, "destroy"])
                .status();
        }
        for (name, was) in FORWARDING.iter().zip(&self.forwarding) {
            let _ = Command::new("/usr/sbin/sysctl")
                .arg(format!("{name}={was}"))
                .status();
        }
    }
}

/// Where a probe by one interface goes: an address of each family that
/// only that interface reaches.
#[derive(Clone, Copy)]
struct Dest {
    v4: Ipv4Addr,
    v6: Ipv6Addr,
}

/// What sees the packets that leave by one interface, for the whole test,
/// at the far end of its link: what the interface's own capture shows is
/// not what left (tcpdump on a utun or a gif sees nothing they send). Each
/// is written to a file as a line of tcpdump's form.
struct Watch {
    source: Source,
    file: PathBuf,
    errors: PathBuf,
}

enum Source {
    /// `tcpdump` on a card, a bridge, a generic tunnel or the loopback.
    Tcpdump(Child),
    /// What the test reads from a utun it made. tcpdump on a utun sees no
    /// packet leave by it: what leaves is what its owner reads.
    Device {
        stop: Arc<AtomicBool>,
        reader: Option<thread::JoinHandle<()>>,
    },
}

/// The source ports in a line of tcpdump's: an encapsulated packet's line
/// holds the outer packet's addresses, then the inner one's.
fn sources(line: &str) -> Vec<u16> {
    let pieces: Vec<&str> = line.split(" > ").collect();
    let heads = pieces.iter().take(pieces.len().saturating_sub(1));
    let port = |head: &&str| head.rsplit('.').next()?.parse::<u16>().ok();
    heads.filter_map(port).collect()
}

/// The source address and port of the IP packet a utun gives its reader,
/// after its 4-byte family, as tcpdump writes them.
fn source_of(packet: &[u8]) -> Option<String> {
    let ip = packet.get(4..)?;
    let (address, rest): (IpAddr, &[u8]) = match ip.first()? >> 4 {
        4 => {
            let header = usize::from(ip[0] & 0xf) * 4;
            let from: [u8; 4] = ip.get(12..16)?.try_into().ok()?;
            (Ipv4Addr::from(from).into(), ip.get(header..)?)
        }
        6 => {
            let from: [u8; 16] = ip.get(8..24)?.try_into().ok()?;
            (Ipv6Addr::from(from).into(), ip.get(40..)?)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?);
    Some(format!("{address}.{port} > "))
}

impl Watch {
    /// Reads what leaves by `device`, until dropped.
    fn on_device(device: &Utun, file: PathBuf) -> Self {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        use std::io::Write as _;
        let control = device.control.try_clone().expect("a copy");
        let mut out = File::create(&file).expect("a file");
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let reader = thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let wait = Timespec {
                tv_sec: 0,
                tv_nsec: 50_000_000,
            };
            while !stopped.load(Ordering::SeqCst) {
                let mut ready = [PollFd::new(&control, PollFlags::IN)];
                if poll(&mut ready, Some(&wait)).unwrap_or(0) == 0 {
                    continue;
                }
                let Ok(read) = rustix::io::read(&control, &mut buffer[..]) else {
                    continue;
                };
                if let Some(line) = source_of(&buffer[..read]) {
                    let _ = writeln!(out, "IP {line}");
                }
            }
        });
        Self {
            source: Source::Device {
                stop,
                reader: Some(reader),
            },
            errors: file.with_extension("err"),
            file,
        }
    }

    fn start(interface: &str, file: PathBuf) -> Self {
        let out = File::create(&file).expect("a file");
        let errors = file.with_extension("err");
        let tcpdump = Command::new("/usr/sbin/tcpdump")
            .args(["-i", interface, "-n", "-l", "-s", "160"])
            .stdout(out)
            .stderr(File::create(&errors).expect("a file"))
            .spawn()
            .expect("start tcpdump");
        Self {
            source: Source::Tcpdump(tcpdump),
            file,
            errors,
        }
    }

    /// What tcpdump wrote, both streams, for a failure's message.
    fn shown(&self) -> String {
        let read = |path: &PathBuf| std::fs::read_to_string(path).unwrap_or_default();
        format!("{}{}", read(&self.errors), read(&self.file))
    }

    /// Whether a packet from the source port `port` was seen.
    fn saw(&self, port: u16) -> bool {
        let text = std::fs::read_to_string(&self.file).unwrap_or_default();
        text.lines().flat_map(sources).any(|seen| seen == port)
    }

    /// How many packets from source ports in `ports` were seen.
    fn count(&self, ports: std::ops::Range<u16>) -> usize {
        let text = std::fs::read_to_string(&self.file).unwrap_or_default();
        text.lines()
            .flat_map(sources)
            .filter(|port| ports.contains(port))
            .count()
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        match &mut self.source {
            Source::Tcpdump(tcpdump) => {
                let _ = tcpdump.kill();
                let _ = tcpdump.wait();
            }
            Source::Device { stop, reader } => {
                stop.store(true, Ordering::SeqCst);
                if let Some(reader) = reader.take() {
                    let _ = reader.join();
                }
            }
        }
    }
}

/// Writes Ethernet frames onto an interface, with `bpf`.
struct Injector(OwnedFd);

impl Injector {
    fn on(interface: &str) -> Self {
        let mut opened = (0..64).filter_map(|n| {
            File::options()
                .read(true)
                .write(true)
                .open(format!("/dev/bpf{n}"))
                .ok()
        });
        let bpf = OwnedFd::from(opened.next().expect("a bpf device"));
        let mut request = [0u8; 32];
        request[..interface.len()].copy_from_slice(interface.as_bytes());
        // `BIOCSETIF`.
        let number = ioc(IOC_IN, b'B', 108, request.len());
        // SAFETY: `request` is a live `struct ifreq` of the size in `number`.
        let set = unsafe { libc::ioctl(bpf.as_raw_fd(), number, request.as_ptr()) };
        assert_eq!(set, 0, "BIOCSETIF: {}", std::io::Error::last_os_error());
        let complete: libc::c_uint = 1;
        // `BIOCSHDRCMPLT`: the frame's own source address is kept.
        let number = ioc(IOC_IN, b'B', 117, size_of::<libc::c_uint>());
        // SAFETY: `complete` is a live integer of the size in `number`.
        let set = unsafe { libc::ioctl(bpf.as_raw_fd(), number, &raw const complete) };
        assert_eq!(set, 0, "BIOCSHDRCMPLT: {}", std::io::Error::last_os_error());
        Self(bpf)
    }

    fn write(&self, frame: &[u8]) {
        // SAFETY: `frame` is live for its whole length.
        let sent = unsafe { libc::write(self.0.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
        assert_eq!(
            sent,
            frame.len() as isize,
            "{}",
            std::io::Error::last_os_error()
        );
    }
}

/// The ones' complement sum of `bytes`, as IP's checksums use.
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A UDP datagram or a TCP SYN from `sport` to `dport`, without its
/// checksum, which [`frame`] fills in.
fn transport(tcp: bool, sport: u16, dport: u16) -> Vec<u8> {
    let ports = [sport.to_be_bytes(), dport.to_be_bytes()].concat();
    match tcp {
        // Sequence 1, no acknowledgement, a header of 20 bytes, SYN, a
        // window, no checksum yet, no urgent pointer.
        true => [
            &ports[..],
            &[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0],
        ]
        .concat(),
        false => [&ports[..], &[0, 12, 0, 0], b"dns?"].concat(),
    }
}

/// An Ethernet frame to `to` carrying `segment` from `from` to `dest`.
fn frame(to: [u8; 6], from: IpAddr, dest: IpAddr, tcp: bool, mut segment: Vec<u8>) -> Vec<u8> {
    let proto: u8 = if tcp { 6 } else { 17 };
    let at = if tcp { 16 } else { 6 };
    let length = segment.len() as u16;
    let (kind, header, pseudo) = match (from, dest) {
        (IpAddr::V4(from), IpAddr::V4(dest)) => {
            let mut header = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, proto, 0, 0];
            header[2..4].copy_from_slice(&(20 + length).to_be_bytes());
            header.extend_from_slice(&from.octets());
            header.extend_from_slice(&dest.octets());
            let sum = checksum(&header);
            header[10..12].copy_from_slice(&sum.to_be_bytes());
            let pseudo = [
                &from.octets()[..],
                &dest.octets(),
                &[0, proto],
                &length.to_be_bytes(),
            ]
            .concat();
            ([8, 0], header, pseudo)
        }
        (IpAddr::V6(from), IpAddr::V6(dest)) => {
            let mut header = vec![0x60, 0, 0, 0];
            header.extend_from_slice(&length.to_be_bytes());
            header.extend_from_slice(&[proto, 64]);
            header.extend_from_slice(&from.octets());
            header.extend_from_slice(&dest.octets());
            let pseudo = [
                &from.octets()[..],
                &dest.octets(),
                &u32::from(length).to_be_bytes(),
                &[0, 0, 0, proto],
            ]
            .concat();
            ([0x86, 0xdd], header, pseudo)
        }
        _ => panic!("one family"),
    };
    let sum = checksum(&[pseudo, segment.clone()].concat());
    segment[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    let mut frame = [&to[..], &NEIGHBOUR_MAC, &kind, &header, &segment].concat();
    frame.resize(frame.len().max(60), 0);
    frame
}

/// The hardware address of an interface.
fn hardware(name: &str) -> [u8; 6] {
    let shown = Command::new("/sbin/ifconfig").arg(name).output();
    let text = String::from_utf8_lossy(&shown.expect("ifconfig").stdout).into_owned();
    let ether = text.lines().find_map(|l| l.trim().strip_prefix("ether "));
    let parts = ether.expect("an address").trim().split(':');
    let parts: Vec<u8> = parts.map(|p| u8::from_str_radix(p, 16).unwrap()).collect();
    parts.try_into().expect("six bytes")
}

/// Starts a TCP connection from `sport` to `dest`, and leaves it: only its
/// first packet is wanted.
fn syn(sport: u16, dest: SocketAddr) -> bool {
    let family = if dest.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    // SAFETY: no pointers are passed.
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
    assert!(fd >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: just opened, and owned by nothing else.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let any: SocketAddr = match dest {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, sport).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, sport).into(),
    };
    let raw = |addr: SocketAddr| socket2_like(addr);
    let (local, local_len) = raw(any);
    // SAFETY: the address is live and its length is passed.
    let bound = unsafe { libc::bind(socket.as_raw_fd(), local.as_ptr().cast(), local_len) };
    if bound != 0 {
        let error = std::io::Error::last_os_error();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse, "bind: {error}");
        return false;
    }
    // SAFETY: plain flags on a live socket.
    unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    let (remote, remote_len) = raw(dest);
    // SAFETY: as above. In progress, refused or unreachable: all the same.
    unsafe { libc::connect(socket.as_raw_fd(), remote.as_ptr().cast(), remote_len) };
    thread::sleep(Duration::from_millis(20));
    true
}

/// A socket address as the system calls take it: its bytes and length.
fn socket2_like(addr: SocketAddr) -> (Vec<u8>, libc::socklen_t) {
    match addr {
        SocketAddr::V4(v4) => {
            let raw = libc::sockaddr_in {
                sin_len: size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as u8,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: plain data, read as its bytes.
            let bytes = unsafe {
                std::slice::from_raw_parts((&raw const raw).cast::<u8>(), size_of_val(&raw))
            };
            (bytes.to_vec(), size_of_val(&raw) as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            // SAFETY: plain data, for which all zeroes is valid.
            let mut raw: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            raw.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
            raw.sin6_family = libc::AF_INET6 as u8;
            raw.sin6_port = v6.port().to_be();
            raw.sin6_addr.s6_addr = v6.ip().octets();
            // SAFETY: plain data, read as its bytes.
            let bytes = unsafe {
                std::slice::from_raw_parts((&raw const raw).cast::<u8>(), size_of_val(&raw))
            };
            (bytes.to_vec(), size_of_val(&raw) as libc::socklen_t)
        }
    }
}

/// The machine the shared check runs on.
struct World {
    dests: Vec<(String, Dest)>,
    watches: Vec<(String, Watch)>,
    ingress: Injector,
    ingress_mac: [u8; 6],
    /// Kept for as long as the tunnels must exist.
    _tunnels: [Utun; 2],
}

/// The address of the made-up neighbour on the ingress pair.
const SENDER: Dest = Dest {
    v4: Ipv4Addr::new(198, 18, 8, 9),
    v6: Ipv6Addr::new(0x2001, 0xdb8, 8, 0, 0, 0, 0, 9),
};

impl World {
    fn dest(&self, interface: &str) -> Dest {
        let found = self.dests.iter().find(|(name, _)| name == interface);
        found
            .unwrap_or_else(|| panic!("no address by {interface}"))
            .1
    }

    fn watch(&self, interface: &str) -> &Watch {
        let found = self.watches.iter().find(|(name, _)| name == interface);
        &found.unwrap_or_else(|| panic!("no watch on {interface}")).1
    }

    /// Sends one probe, and gives the source port it was sent from.
    fn send(&self, probe: Probe<'_>) -> u16 {
        let dest = self.dest(probe.interface);
        let addr: IpAddr = if probe.v6 {
            dest.v6.into()
        } else {
            dest.v4.into()
        };
        // A port something on the runner holds already is passed over.
        let mut sport = next_port();
        if probe.forwarded {
            let from: IpAddr = if probe.v6 {
                SENDER.v6.into()
            } else {
                SENDER.v4.into()
            };
            let segment = transport(probe.tcp, sport, probe.port);
            self.ingress
                .write(&frame(self.ingress_mac, from, addr, probe.tcp, segment));
        } else if probe.tcp {
            while !syn(sport, (addr, probe.port).into()) {
                sport = next_port();
            }
        } else {
            let any: IpAddr = if probe.v6 {
                Ipv6Addr::UNSPECIFIED.into()
            } else {
                Ipv4Addr::UNSPECIFIED.into()
            };
            let socket = loop {
                match UdpSocket::bind((any, sport)) {
                    Ok(socket) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                        sport = next_port();
                    }
                    Err(error) => panic!("bind: {error}"),
                }
            };
            let _ = socket.send_to(b"dns?", (addr, probe.port));
        }
        sport
    }
}

impl BlockWorld for World {
    // Nothing is timed. A packet to a port the block leaves alone follows
    // the probe the same way, and once it is seen, the probe would have been
    // seen before it.
    fn leaves(&self, probe: Probe<'_>) -> bool {
        let sport = self.send(probe);
        let after = Probe {
            tcp: false,
            port: 9,
            ..probe
        };
        let follower = self.send(after);
        let watch = self.watch(probe.interface);
        let started = Instant::now();
        while !watch.saw(follower) {
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "{probe:?}: the packet after it was not seen\n{}",
                watch.shown()
            );
            thread::sleep(Duration::from_millis(5));
        }
        watch.saw(sport)
    }

    fn leaving_during(&self, interface: &str, change: &mut dyn FnMut()) -> usize {
        let dest = self.dest(interface).v4;
        let stop = Arc::new(AtomicBool::new(false));
        let first = NEXT_PORT.load(Ordering::SeqCst);
        // The sender takes ports of its own, well after the probes'.
        let base = first.wrapping_add(10_000);
        let sender = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let mut n = 0u16;
                while !stop.load(Ordering::SeqCst) && n < 5_000 {
                    if let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, base + n)) {
                        let _ = socket.send_to(b"dns?", (dest, 53));
                    }
                    n += 1;
                    thread::sleep(Duration::from_millis(2));
                }
                n
            })
        };
        thread::sleep(Duration::from_millis(100));
        change();
        thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::SeqCst);
        let sent = sender.join().expect("the sender");
        NEXT_PORT.store(base + sent + 1, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(500));
        self.watch(interface).count(base..base + sent)
    }

    // pf's rules outlive the process that set them, so all under the
    // product's anchor are an earlier run's, and are replaced: there is no
    // telling theirs from ours.
    fn put_theirs(&self, _beside: bool) -> Result<(), Missing> {
        Err(Missing::Os(
            "pf's rules have no owner, and only root can load them, so all \
             under the product's anchor are taken as an earlier run's",
        ))
    }

    fn theirs_are_there(&self) -> bool {
        false
    }

    fn take_theirs(&self) {}

    fn set_neighbour(&self, present: bool) {
        match present {
            true => {
                let rule = "pass out quick on lo0 proto udp to any port 9 no state\n";
                system_with_input(&["-a", NEIGHBOUR, "-f", "-"], rule);
            }
            false => system_with_input(&["-a", NEIGHBOUR, "-F", "rules"], ""),
        }
    }

    fn neighbour_is_there(&self) -> bool {
        let out = Command::new("/sbin/pfctl")
            .args(["-a", NEIGHBOUR, "-s", "rules"])
            .output()
            .expect("pfctl");
        String::from_utf8_lossy(&out.stdout).contains("port = 9")
    }

    // One rule of the block changes: DNS over TLS by UDP is no longer
    // rejected.
    fn tamper(&self) {
        let shown = Command::new("/sbin/pfctl")
            .args(["-a", TEST_ANCHOR, "-s", "rules"])
            .output()
            .expect("pfctl");
        let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
        let free = pf::free_in(&pf::rule_lines(&shown)).expect("our rules");
        let rules = pf::rules(&free).replace(
            "block return out quick proto { tcp udp } to any port { 53 853 }",
            "block return out quick proto { tcp udp } to any port 53\n\
             block return out quick proto tcp to any port 853",
        );
        system_with_input(&["-a", TEST_ANCHOR, "-f", "-"], &rules);
    }

    // As a service that died: its rules, for a tunnel that is gone, and pf
    // on with a reference nobody gives back.
    fn leave_behind(&self) {
        let free = ["utun250", pf::LOOPBACK].map(ToString::to_string);
        system_with_input(&["-a", TEST_ANCHOR, "-f", "-"], &pf::rules(&free));
        system_with_input(&["-E"], "");
    }
}

/// Runs pfctl with `input`, which must succeed.
fn system_with_input(args: &[&str], input: &str) {
    use std::io::Write as _;
    let mut child = Command::new("/sbin/pfctl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("pfctl");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(input.as_bytes()).expect("write");
    drop(stdin);
    let status = child.wait().expect("pfctl");
    assert!(status.success(), "pfctl {args:?}: {status}");
}

/// Where what leaves by `name` arrives: the other end of a made-up pair.
fn far_end(name: &str) -> &str {
    match name {
        n if n == CARD[0] => CARD[1],
        n if n == BRIDGE => MEMBER[1],
        n => n,
    }
}

/// Sets `neighbour`'s hardware address by hand, with the route message
/// `ndp -s` sends. Not `ndp` itself: macOS 15's sets one only on the kinds
/// of interface it lists, which leave out bridges and VLANs.
fn neighbour_v6(name: &str, neighbour: Ipv6Addr) {
    let c_name = std::ffi::CString::new(name).expect("a name");
    // SAFETY: a NUL-terminated string that outlives the call.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    assert_ne!(index, 0, "no index for {name}");
    let index = u16::try_from(index).expect("an index");
    // SAFETY: plain data, for which all zeroes is valid.
    let mut dest: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    dest.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
    dest.sin6_family = libc::AF_INET6 as u8;
    dest.sin6_addr.s6_addr = neighbour.octets();
    // SAFETY: as above.
    let mut link: libc::sockaddr_dl = unsafe { std::mem::zeroed() };
    link.sdl_len = size_of::<libc::sockaddr_dl>() as u8;
    link.sdl_family = libc::AF_LINK as u8;
    link.sdl_index = index;
    link.sdl_type = 6; // IFT_ETHER
    link.sdl_alen = 6;
    for (at, byte) in NEIGHBOUR_MAC.iter().enumerate() {
        link.sdl_data[at] = *byte as libc::c_char;
    }
    // SAFETY: as above.
    let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
    let body = size_of_val(&dest) + size_of_val(&link);
    header.rtm_msglen = (size_of_val(&header) + body) as u16;
    header.rtm_version = libc::RTM_VERSION as u8;
    header.rtm_type = libc::RTM_ADD as u8;
    header.rtm_index = index;
    // Not `RTF_LLINFO`: the kernel sets it, and on a route that has it
    // already but no neighbour yet, it puts an empty address in place of
    // the one given (`nd6_rtrequest`), as `ndp -an` then shows.
    header.rtm_flags = libc::RTF_UP | libc::RTF_HOST | libc::RTF_STATIC;
    header.rtm_addrs = libc::RTA_DST | libc::RTA_GATEWAY;
    header.rtm_seq = 1;
    let bytes = |value: *const u8, len: usize| {
        // SAFETY: each value is plain data, live for the call, of `len` bytes.
        unsafe { std::slice::from_raw_parts(value, len) }.to_vec()
    };
    let message = [
        bytes((&raw const header).cast(), size_of_val(&header)),
        bytes((&raw const dest).cast(), size_of_val(&dest)),
        bytes((&raw const link).cast(), size_of_val(&link)),
    ]
    .concat();
    let started = Instant::now();
    loop {
        // SAFETY: no pointers are passed.
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: just opened, and owned by nothing else.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: the message is live for its whole length.
        let written =
            unsafe { libc::write(socket.as_raw_fd(), message.as_ptr().cast(), message.len()) };
        let error = std::io::Error::last_os_error();
        // The kernel takes it only once the address's prefix is on the
        // link, a moment after the address is set.
        if written == message.len() as isize || error.raw_os_error() == Some(libc::EEXIST) {
            return;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "neighbour {neighbour} on {name}: {error}"
        );
        thread::sleep(Duration::from_millis(200));
    }
}

/// Sets up the interfaces of every kind, each with addresses only it
/// reaches, and a watch on each.
fn world(dir: &std::path::Path) -> (World, Undo) {
    let mut undo = Undo {
        names: Vec::new(),
        forwarding: FORWARDING.map(sysctl),
    };
    for name in INGRESS.iter().chain(&CARD) {
        create(name);
        undo.names.push(name.to_string());
    }
    for name in MEMBER {
        create(name);
        undo.names.push(name.to_string());
    }
    for [first, second] in [INGRESS, CARD, MEMBER] {
        ifconfig(&[made(first), "peer", second]);
        ifconfig(&[made(second), "up"]);
    }
    ifconfig(&[made(MEMBER[0]), "up"]);
    create(BRIDGE);
    undo.names.push(BRIDGE.to_string());
    ifconfig(&[made(BRIDGE), "vlan", "70", "vlandev", made(MEMBER[0])]);
    for name in FORWARDING {
        system("/usr/sbin/sysctl", &[&format!("{name}=1")]);
    }

    let mut dests = Vec::new();
    // On a link: an address and a neighbour, whose hardware address is set
    // by hand so that nothing needs an answer.
    let on_link = |name: &str, n: u8, dests: &mut Vec<(String, Dest)>| {
        let name = made(name);
        ifconfig(&[name, "inet", &format!("198.18.{n}.1/24"), "up"]);
        let v6 = format!("2001:db8:{n:x}::1");
        ifconfig(&[name, "inet6", &v6, "prefixlen", "64", "alias"]);
        let neighbour = format!("198.18.{n}.9");
        let neighbour6 = format!("2001:db8:{n:x}::9");
        let mac = "02:00:00:00:00:09";
        system("/usr/sbin/arp", &["-s", &neighbour, mac]);
        neighbour_v6(name, neighbour6.parse().expect("an address"));
        dests.push((
            name.to_string(),
            Dest {
                v4: neighbour.parse().unwrap(),
                v6: neighbour6.parse().unwrap(),
            },
        ));
    };
    on_link(INGRESS[0], 8, &mut dests);
    on_link(CARD[0], 4, &mut dests);
    on_link(BRIDGE, 5, &mut dests);
    // Point to point: the other end is reached by this interface alone.
    let p2p = |name: &str, n: u8, dests: &mut Vec<(String, Dest)>| {
        let name = made(name);
        let (here, there) = (format!("198.18.{n}.1"), format!("198.18.{n}.2"));
        ifconfig(&[name, "inet", &here, &there, "up"]);
        let (here6, there6) = (format!("2001:db8:{n:x}::1"), format!("2001:db8:{n:x}::2"));
        ifconfig(&[name, "inet6", &here6, &there6, "prefixlen", "128"]);
        dests.push((
            name.to_string(),
            Dest {
                v4: there.parse().unwrap(),
                v6: there6.parse().unwrap(),
            },
        ));
    };
    let tunnels = [utun(), utun()];
    p2p(&tunnels[0].name, 10, &mut dests);
    p2p(&tunnels[1].name, 11, &mut dests);
    dests.push((
        pf::LOOPBACK.to_string(),
        Dest {
            v4: Ipv4Addr::LOCALHOST,
            v6: Ipv6Addr::LOCALHOST,
        },
    ));
    let watches = dests
        .iter()
        .filter(|(name, _)| name != INGRESS[0])
        .map(|(name, _)| {
            let file = dir.join(format!("{name}.txt"));
            let device = tunnels.iter().find(|t| &t.name == name);
            let watch = match device {
                Some(device) => Watch::on_device(device, file),
                None => Watch::start(far_end(name), file),
            };
            (name.clone(), watch)
        })
        .collect();
    let world = World {
        dests,
        watches,
        ingress: Injector::on(INGRESS[1]),
        ingress_mac: hardware(INGRESS[0]),
        _tunnels: tunnels,
    };
    world.seen_by_every_watch();
    (world, undo)
}

impl World {
    /// The interface, the routes to its addresses and the neighbours, for
    /// a failure's message.
    fn state(&self, name: &str) -> String {
        let dest = self.dest(name);
        let run = |program: &str, args: &[&str]| {
            let out = Command::new(program).args(args).output().expect(program);
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let shown = run("/sbin/ifconfig", &[name]);
        let route = run("/sbin/route", &["-n", "get", &dest.v4.to_string()]);
        let route6 = run(
            "/sbin/route",
            &["-n", "get", "-inet6", &dest.v6.to_string()],
        );
        let neighbours = run("/usr/sbin/ndp", &["-an"]);
        format!("{shown}\n{route}\n{route6}\n{neighbours}")
    }

    /// Waits until each watch sees a packet of each family to a port that
    /// is not DNS's, sent here and, but by the loopback interface,
    /// forwarded: so that the check's first probes cannot be missed by a
    /// watch not started yet or an address still being checked for
    /// duplicates, and a harness that sees nothing fails here, saying why.
    fn seen_by_every_watch(&self) {
        for (name, watch) in &self.watches {
            for bits in 0..4 {
                let (forwarded, v6) = (bits & 2 != 0, bits & 1 != 0);
                if forwarded && name == pf::LOOPBACK {
                    continue;
                }
                let probe = Probe {
                    interface: name,
                    forwarded,
                    v6,
                    tcp: false,
                    port: 9,
                };
                let started = Instant::now();
                let seen = loop {
                    let sport = self.send(probe);
                    let sent = Instant::now();
                    while !watch.saw(sport) && sent.elapsed() < Duration::from_millis(500) {
                        thread::sleep(Duration::from_millis(20));
                    }
                    if watch.saw(sport) {
                        break true;
                    }
                    if started.elapsed() > Duration::from_secs(15) {
                        break false;
                    }
                };
                let waited = started.elapsed();
                say(&format!(
                    "WATCH {name} forwarded={forwarded} v6={v6}: {seen} after {waited:?}"
                ));
                assert!(
                    seen,
                    "{name} forwarded={forwarded} v6={v6}: nothing seen\n{}\n{}",
                    watch.shown(),
                    self.state(name)
                );
            }
        }
    }
}

// Security rule: the shared DNS block check passes on the platform's own
// `MacDns`, under the tests' anchor, with packets sent here and forwarded,
// by interfaces of every kind macOS can have.
#[test]
fn passes_the_shared_dns_block_check() {
    alone_as_root_in(
        module_path!(),
        "passes_the_shared_dns_block_check",
        "dns block",
        || {
            let dir = state_dir("dns-block");
            let _cleanup = Cleanup(vec![dir.clone()]);
            std::fs::create_dir_all(&dir).expect("the folder");
            let _pf = super::pf::tests::PfAsItWas::now();
            let (world, _undo) = world(&dir);
            let [tunnel, second] = [0, 1].map(|n| world._tunnels[n].name.clone());
            let physical = MacRoutes::unchecked(&dir)
                .capture_physical(ip("192.0.2.1"))
                .expect("capture");
            let interfaces = BlockInterfaces {
                tunnel: &tunnel,
                second: &second,
                loopback: pf::LOOPBACK,
                card: CARD[0],
                layer2: Err(Missing::Os(
                    "macOS has no layer-2 tunnel without a kernel extension",
                )),
                bridge: Ok(BRIDGE),
                forwarded: Ok(()),
                ipsec: Err(Missing::Machine {
                    why: "only a configured IKEv2 or Network Extension VPN makes one",
                    tested: "by its kind alone, in pf_tests' \
                             only_software_tunnels_are_let_through",
                }),
                lookalike: Err(Missing::Os(
                    "the kernel names every utun, and no interface can be renamed",
                )),
                // Measured on macOS 26 runners: a gif tunnel over the card
                // carried the IPv6 it was given, seen wrapped at the far
                // end, but no IPv4 at all, though its route was right.
                unknown: Err(Missing::Machine {
                    why: "gif, the one other kind macOS makes without an \
                          extension, carries no IPv4 on GitHub's runners",
                    tested: "by its kind alone, in pf_tests' \
                             only_software_tunnels_are_let_through; on a real \
                             Mac still to confirm",
                }),
                missing: MISSING,
            };
            say(&format!("DNS BLOCK on {tunnel} and {second}"));
            for name in [&tunnel[..], pf::LOOPBACK, CARD[0], BRIDGE] {
                say(&format!("KIND {name}: {:?}", route_socket::kind(name)));
            }
            check_dns_block(&MacDns, &interfaces, &world, &physical);
        },
    );
}
