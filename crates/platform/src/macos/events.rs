//! Network change notifications on macOS, from a routing socket.
//!
//! A subscription opens a routing socket, which the kernel tells about every
//! change of a route, an address or an interface, for IPv4 and IPv6, and
//! only then looks at the network for the first time, so a change after that
//! look waits in the socket and is not missed. A notice only wakes a worker
//! thread. The worker reads every notice waiting, then lists the interfaces,
//! addresses and routes again and compares what matters with what it saw
//! last:
//!
//! - `PhysicalChanged` when what the connection relies on, as on the other
//!   systems, changes: the watched interface is gone, replaced or down; its
//!   IPv4 addresses, or the lengths of their networks, change; or the routers
//!   of its IPv4 default routes change. A default route scoped to the interface counts too: macOS keeps
//!   one there when another network becomes the first choice, so that alone
//!   changes nothing. No other route through the interface counts.
//! - `Ipv6Changed` when an IPv6 route that counts (see `routes.rs`) or
//!   address changes on any interface.
//!
//! Neither counts the product's own routes, which carry [`OURS`]. IPv6 also
//! leaves out link-local, multicast and loopback routes and addresses. The
//! tunnel's other IPv6 routes and addresses are not told apart, as on
//! Windows: it has none, and an event too many only makes the service check
//! again.
//!
//! A watched network that only lost something (its link, an address, a
//! router) is reported only if it is still so after [`SETTLE`]. The system
//! takes a network's routes out and puts them back when the order of the
//! networks changes, and a look can fall between the two. Anything new is
//! reported at once, and IPv6 changes are never held back.
//!
//! The first look is compared with the captured [`PhysicalNetwork`], so a
//! change between capture and subscribe is reported too.
//!
//! When notices come faster than they are read, the kernel drops those that
//! do not fit in the socket's buffer and does not say so. Nothing is missed:
//! a notice is dropped only while the buffer is full, so the worker is about
//! to read it, and its look comes after that reading. So the worker looks
//! after any notice, whatever it says. A look that fails sends both events,
//! and an error on the socket sends both and ends the subscription's events.
//!
//! Sleep and wake are not sent, which the contract allows. A resume shows up
//! as link, address and route changes.
//!
//! Dropping the [`Subscription`] wakes the worker by closing its end of a
//! socket pair, and waits for it to end, which closes the routing socket.
//!
//! Full mode is not complete yet, so
//! [`NetworkEvents::reports_ipv6_changes`] still answers `false`, although
//! `Ipv6Changed` is sent.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::RecvFlags;

use super::route_socket::{self, Interface, Route, Route6};
use super::routes::{OURS, counts, stays_local};
use crate::journal::Prefix;
use crate::{Error, NetworkEvent, NetworkEvents, PhysicalNetwork, Result, Subscription};

/// What is sent when what changed is unknown.
const BOTH: [NetworkEvent; 2] = [NetworkEvent::PhysicalChanged, NetworkEvent::Ipv6Changed];

/// How long a watched network that lost something has to get it back before
/// that is reported, as on Linux.
pub(super) const SETTLE: Duration = Duration::from_secs(2);

/// Room for any one notice. One that is longer is cut short, which does not
/// matter: its content is not used.
const BUFFER: usize = 1 << 12;

/// The most notices read before a look, so that no flood of them keeps the
/// worker from looking.
const MOST_NOTICES: usize = 1024;

/// What a connection relies on about the watched interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Physical {
    /// Its number, or `None` when no interface has its name.
    pub(super) index: Option<u16>,
    pub(super) up: bool,
    /// Each with the length of the network it is on.
    pub(super) addresses: Vec<(Ipv4Addr, u8)>,
    /// The routers of its IPv4 default routes that are not the product's,
    /// scoped ones included: the unspecified address for one straight onto
    /// the link.
    pub(super) routers: Vec<Ipv4Addr>,
}

impl Physical {
    /// Whether this is `before` with nothing new: the same interface, not
    /// come up, with no address and no router that it did not have.
    fn only_lost(&self, before: &Self) -> bool {
        fn none_new<T: PartialEq>(now: &[T], then: &[T]) -> bool {
            now.iter().all(|one| then.contains(one))
        }
        self.index == before.index
            && self.up <= before.up
            && none_new(&self.addresses, &before.addresses)
            && none_new(&self.routers, &before.routers)
    }
}

/// What a subscription compares from one look to the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct State {
    pub(super) physical: Physical,
    /// Where IPv6 could go, on every interface: the routes that count.
    pub(super) ipv6_routes: Vec<(Ipv6Addr, u8, u16, Option<Ipv6Addr>)>,
    /// The IPv6 addresses that count, by interface number.
    pub(super) ipv6_addresses: Vec<(u16, Ipv6Addr)>,
}

fn sorted<T: Ord>(list: impl Iterator<Item = T>) -> Vec<T> {
    let mut list: Vec<T> = list.collect();
    list.sort();
    list.dedup();
    list
}

/// What matters, from the interfaces and routes listed, about the interface
/// named `watched` and about IPv6 on every interface.
pub(super) fn state(
    watched: &str,
    interfaces: &[Interface],
    table: &[Route],
    table6: &[Route6],
) -> State {
    let wire = interfaces.iter().find(|i| i.name == watched);
    let index = wire.map(|i| i.index);
    let default = |r: &&Route| r.dest.prefix_len() == 0 && r.flags & libc::RTF_WASCLONED == 0;
    let routers = table
        .iter()
        .filter(default)
        .filter(|r| Some(r.index) == index && r.flags & OURS == 0)
        .map(|r| r.router.unwrap_or(Ipv4Addr::UNSPECIFIED));
    let ipv6_routes = table6
        .iter()
        .filter(|r| counts(r) && r.flags & OURS == 0 && !stays_local(&r.dest))
        .filter_map(|r| match r.dest {
            Prefix::V6(dest, len) => Some((dest, len, r.index, r.router)),
            Prefix::V4(_) => None,
        });
    let ipv6_addresses = interfaces.iter().flat_map(|i| {
        let addresses = i.v6_addresses().into_iter();
        addresses
            .filter(|addr| !stays_local(&Prefix::V6(*addr, 128)))
            .map(|addr| (i.index, addr))
    });
    State {
        physical: Physical {
            index,
            up: wire.is_some_and(Interface::is_up),
            addresses: sorted(
                wire.into_iter()
                    .flat_map(|i| i.v4.iter().map(|a| (a.addr, a.prefix_len))),
            ),
            routers: sorted(routers),
        },
        ipv6_routes: sorted(ipv6_routes),
        ipv6_addresses: sorted(ipv6_addresses),
    }
}

/// Lists the network as it is now and picks out what matters.
fn look(watched: &str) -> Result<State> {
    let interfaces = route_socket::interfaces()?;
    let (table, table6) = (route_socket::table()?, route_socket::table6()?);
    Ok(state(watched, &interfaces, &table, &table6))
}

/// Whether the interface as it is now no longer matches what was captured:
/// gone or down, an address the capture did not have, or no default route by
/// the captured next hop. (The capture lists the addresses of every
/// interface, so an address that has gone from this one is noticed only from
/// the subscription's own first look onwards.)
pub(super) fn differs_from_capture(now: &Physical, captured: &PhysicalNetwork) -> bool {
    let new_address = now
        .addresses
        .iter()
        .any(|(addr, _)| !captured.own_addresses.contains(addr));
    let hop_gone = captured
        .next_hop
        .is_some_and(|hop| !now.routers.contains(&hop));
    !now.up || new_address || hop_gone
}

/// The events for `now`, compared with `last`, which becomes what was
/// reported. A watched network that only lost something is held back until
/// `deadline`, which this sets to `settle` from now the first time; it is
/// reported only if it still differs then.
fn compare(
    last: &mut State,
    now: State,
    deadline: &mut Option<Instant>,
    settle: Duration,
) -> Vec<NetworkEvent> {
    let mut events = Vec::new();
    if (&last.ipv6_routes, &last.ipv6_addresses) != (&now.ipv6_routes, &now.ipv6_addresses) {
        events.push(NetworkEvent::Ipv6Changed);
        last.ipv6_routes = now.ipv6_routes;
        last.ipv6_addresses = now.ipv6_addresses;
    }
    if now.physical == last.physical {
        // Back as it was, if it had lost something: nothing to report.
        *deadline = None;
        return events;
    }
    if now.physical.only_lost(&last.physical) {
        let until = *deadline.get_or_insert_with(|| Instant::now() + settle);
        if Instant::now() < until {
            return events;
        }
    }
    *deadline = None;
    last.physical = now.physical;
    events.insert(0, NetworkEvent::PhysicalChanged);
    events
}

/// Why the worker woke.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Wake {
    /// Notices came, or the time given ran out: look again.
    Look,
    /// The subscription was dropped.
    Stop,
}

/// Where the worker waits, for at most `timeout` when given.
pub(super) trait Source {
    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Wake>;
}

/// A routing socket, and the end of a socket pair whose other end closes to
/// say stop.
pub(super) struct Listener {
    socket: OwnedFd,
    stop: UnixStream,
}

impl Listener {
    pub(super) fn open(stop: UnixStream) -> Result<Self> {
        let socket = route_socket::listen()?;
        LIVE.fetch_add(1, Ordering::SeqCst);
        Ok(Self { socket, stop })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Source for Listener {
    /// Waits for notices, or to be stopped, and reads the notices waiting.
    /// Their content is not needed: the worker looks for itself.
    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Wake> {
        let until = timeout.map(|timeout| Instant::now() + timeout);
        loop {
            let left = until.map(|until| until.saturating_duration_since(Instant::now()));
            let left = left.map(Timespec::try_from).transpose();
            let left = left.map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            let mut fds = [
                PollFd::new(&self.socket, PollFlags::IN),
                PollFd::new(&self.stop, PollFlags::IN),
            ];
            match poll(&mut fds, left.as_ref()) {
                Ok(0) if until.is_some() => return Ok(Wake::Look),
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
            let [ready, stopped] = fds.map(|fd| !fd.revents().is_empty());
            if stopped {
                return Ok(Wake::Stop);
            }
            if !ready {
                continue;
            }
            let mut buffer = [0u8; BUFFER];
            for _ in 0..MOST_NOTICES {
                match rustix::net::recv(&self.socket, &mut buffer[..], RecvFlags::DONTWAIT) {
                    // The end of a routing socket: nothing more can be heard.
                    Ok((0, _)) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(_) | Err(Errno::INTR | Errno::NOBUFS) => {}
                    Err(Errno::AGAIN) => break,
                    Err(error) => return Err(error.into()),
                }
            }
            return Ok(Wake::Look);
        }
    }
}

/// The worker: waits on `source`, looks again with `look` after every
/// wake, and sends what changed since `last` (see [`compare`], with
/// `settle`), until stopped or nobody listens.
pub(super) fn watch(
    source: &mut dyn Source,
    look: &dyn Fn() -> Result<State>,
    mut last: State,
    settle: Duration,
    events: &Sender<NetworkEvent>,
) {
    // When a watched network that lost something is reported unless it is
    // back as it was.
    let mut deadline = None;
    loop {
        let timeout =
            deadline.map(|until: Instant| until.saturating_duration_since(Instant::now()));
        let sent = match source.wait(timeout) {
            Ok(Wake::Stop) => return,
            Ok(Wake::Look) => match look() {
                Ok(now) => compare(&mut last, now, &mut deadline, settle),
                // Could not look: say so the safe way.
                Err(_) => {
                    deadline = None;
                    BOTH.to_vec()
                }
            },
            // Nothing more can be heard: say so, and end.
            Err(_) => {
                let _ = BOTH.iter().try_for_each(|event| events.send(*event));
                return;
            }
        };
        if sent.into_iter().any(|event| events.send(event).is_err()) {
            return;
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Runs on this thread once, between starting to listen and the first
    /// look, where a change must not be missed.
    pub(super) static AFTER_LISTENING: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn after_listening() {
    let hook = AFTER_LISTENING.with(|hook| hook.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// macOS network events.
pub(super) struct MacEvents;

impl NetworkEvents for MacEvents {
    fn subscribe(&self, watching: &PhysicalNetwork) -> Result<Subscription> {
        let (stop, stopped) = UnixStream::pair()?;
        // Listening first: a change after the first look then waits in the
        // socket.
        let mut listener = Listener::open(stopped)?;
        #[cfg(test)]
        after_listening();
        let watched = watching.interface.clone();
        let look = move || look(&watched);
        let last = look()?;
        let (events, receiver) = mpsc::channel();
        if differs_from_capture(&last.physical, watching) {
            let _ = events.send(NetworkEvent::PhysicalChanged);
        }
        let worker = std::thread::Builder::new()
            .name("network events".into())
            .spawn(move || watch(&mut listener, &look, last, SETTLE, &events))
            .map_err(Error::from)?;
        let ending = Ending {
            stop: Some(stop),
            worker: Some(worker),
        };
        Ok(Subscription::new(receiver, ending))
    }

    fn reports_ipv6_changes(&self) -> bool {
        false
    }
}

/// What dropping a [`Subscription`] ends: it tells the worker to stop and
/// waits for it, which closes its socket.
struct Ending {
    stop: Option<UnixStream>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for Ending {
    fn drop(&mut self) {
        // The worker's end becomes readable, and stays so.
        drop(self.stop.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// How many subscriptions have a socket open right now.
static LIVE: AtomicUsize = AtomicUsize::new(0);

/// How many subscriptions have a socket open now, for tests.
#[cfg(test)]
pub(super) fn live() -> usize {
    LIVE.load(Ordering::SeqCst)
}
