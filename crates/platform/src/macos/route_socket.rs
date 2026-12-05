//! The kernel's routing tables and network interfaces, by raw calls:
//! route messages on a routing socket (`PF_ROUTE`) to add and delete routes,
//! the `sysctl` that dumps the table, `getifaddrs` for the interfaces, and
//! the interface ioctls that set an address, the packet size and the up
//! flag. What these mean for the product is in `routes.rs`.
//!
//! A route message is an `rt_msghdr` followed by the socket addresses its
//! `rtm_addrs` bits name, in the order of the bits, each padded to a
//! multiple of four bytes (macOS rounds to `uint32_t`, on 64-bit machines
//! too). A netmask in a dump is often cut short: its length byte counts only
//! the bytes up to the last one that is not zero, and a length of zero is a
//! mask of zero.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::BitOr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};

use libc::{c_int, c_ulong};
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::{AddressFamily, SocketType};
use ubc_vpn_core::routes::Ipv4Net;

use crate::journal::Prefix;
use crate::{Error, Result};

/// The size of a route message's header, which the socket addresses follow.
const HEADER: usize = size_of::<libc::rt_msghdr>();

/// Where each socket address goes in a route message, by its `RTA_*` bit.
const RTAX_DST: usize = 0;
const RTAX_GATEWAY: usize = 1;
const RTAX_NETMASK: usize = 2;
const RTAX_MAX: usize = 8;

/// An ioctl's number, as `_IOC` in `<sys/ioccom.h>` makes it: the
/// direction, the size of the argument, the group and the number.
pub(super) const fn ioc(direction: c_ulong, group: u8, number: u8, size: usize) -> c_ulong {
    direction + (((size as c_ulong) & 0x1fff) << 16) + ((group as c_ulong) << 8) + number as c_ulong
}
pub(super) const IOC_IN: c_ulong = 0x8000_0000;
pub(super) const IOC_INOUT: c_ulong = 0xc000_0000;
const IFREQ: usize = size_of::<libc::ifreq>();
const IN6_IFREQ: usize = size_of::<libc::in6_ifreq>();
// The numbers are those of <sys/sockio.h> and <netinet6/in6_var.h>.
pub(super) const SIOCSIFFLAGS: c_ulong = ioc(IOC_IN, b'i', 16, IFREQ);
pub(super) const SIOCGIFFLAGS: c_ulong = ioc(IOC_INOUT, b'i', 17, IFREQ);
pub(super) const SIOCDIFADDR: c_ulong = ioc(IOC_IN, b'i', 25, IFREQ);
pub(super) const SIOCAIFADDR: c_ulong = ioc(IOC_IN, b'i', 26, size_of::<libc::ifaliasreq>());
pub(super) const SIOCSIFMTU: c_ulong = ioc(IOC_IN, b'i', 52, IFREQ);
pub(super) const SIOCDIFADDR_IN6: c_ulong = ioc(IOC_IN, b'i', 25, IN6_IFREQ);
pub(super) const SIOCGIFINFO_IN6: c_ulong = ioc(IOC_INOUT, b'i', 76, size_of::<In6Info>());

/// `in6_ondireq` in `<netinet6/nd6.h>`: what the kernel's IPv6 neighbour
/// discovery holds about one interface. Only the flags are read.
#[repr(C)]
struct In6Info {
    name: [libc::c_char; libc::IFNAMSIZ],
    _mtu_and_timers: [u32; 5],
    flags: u32,
    _recalculate: c_int,
    _counts: [u8; 3],
}

pub(super) const SIOCAIFADDR_IN6: c_ulong = ioc(IOC_IN, b'i', 26, size_of::<In6Alias>());

/// `in6_aliasreq` in `<netinet6/in6_var.h>`: an IPv6 address to add.
#[repr(C)]
struct In6Alias {
    name: [libc::c_char; libc::IFNAMSIZ],
    addr: libc::sockaddr_in6,
    peer: libc::sockaddr_in6,
    mask: libc::sockaddr_in6,
    flags: c_int,
    expires: [u64; 2],
    lifetimes: [u32; 2],
}

/// `SIOCGIFTYPE` in `<sys/sockio_private.h>`: an interface's type and family, as
/// the kernel set them when it made the interface.
const SIOCGIFTYPE: c_ulong = ioc(IOC_INOUT, b'i', 159, IFREQ);

/// The `ifru_type` part of an `ifreq`, in `<net/if_private.h>`.
#[repr(C)]
struct TypeRequest {
    name: [libc::c_char; libc::IFNAMSIZ],
    kind: u32,
    family: u32,
    subfamily: u32,
    _rest: [u8; IFREQ - libc::IFNAMSIZ - 12],
}

/// What the kernel made an interface as: its `IFT_*` type and its
/// `IFNET_FAMILY_*` family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Kind {
    pub(super) kind: u32,
    pub(super) family: u32,
}

/// The interface's [`Kind`]. Set by the kernel alone: no program can choose
/// it, unlike a name.
pub(super) fn kind(name: &str) -> Result<Kind> {
    let mut request: TypeRequest = request(name)?;
    ioctl(
        AddressFamily::INET,
        "SIOCGIFTYPE",
        SIOCGIFTYPE,
        &mut request,
    )?;
    Ok(Kind {
        kind: request.kind,
        family: request.family,
    })
}

/// `IN6_IFF_ANYCAST`: an address nothing is ever sent from.
const ANYCAST: c_int = 0x1;
/// `ND6_INFINITE_LIFETIME`.
const FOR_EVER: u32 = u32::MAX;

/// `ND6_IFF_IFDISABLED`: IPv6 is turned off for the interface.
const IPV6_OFF: u32 = 0x8;

/// One route of a table, as the kernel lists it: an IPv4 one, or a
/// [`Route6`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Route<D = Ipv4Net, A = Ipv4Addr> {
    pub(super) dest: D,
    /// The index of the interface it goes out of.
    pub(super) index: u16,
    /// The router it hands traffic to, for a route through one
    /// (`RTF_GATEWAY`), or `None` for a route straight onto the link.
    pub(super) router: Option<A>,
    /// Its `RTF_*` flags.
    pub(super) flags: c_int,
}

/// One IPv6 route. A link-local address in one holds the number of its
/// interface in its second 16 bits, as the kernel keeps it.
pub(super) type Route6 = Route<Prefix, Ipv6Addr>;

/// One network interface, as `getifaddrs` lists it.
#[derive(Debug, Clone, Default)]
pub(super) struct Interface {
    pub(super) name: String,
    pub(super) index: u16,
    /// Its `IFF_*` flags.
    pub(super) flags: c_int,
    pub(super) mtu: u32,
    pub(super) v4: Vec<V4Address>,
    /// Its IPv6 addresses, as the kernel gave them, so that they can be
    /// handed back to it to remove.
    pub(super) v6: Vec<libc::sockaddr_in6>,
}

impl Interface {
    /// The interface `name`, before anything else about it is read.
    fn named(name: String) -> Self {
        Self {
            name,
            index: 0,
            flags: 0,
            mtu: 0,
            v4: Vec::new(),
            v6: Vec::new(),
        }
    }

    /// Whether it is up: only then does anything go out of it.
    pub(super) fn is_up(&self) -> bool {
        self.flags & libc::IFF_UP != 0
    }

    pub(super) fn v6_addresses(&self) -> Vec<Ipv6Addr> {
        let addresses = self.v6.iter();
        addresses.map(|a| a.sin6_addr.s6_addr.into()).collect()
    }
}

/// One IPv4 address of an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct V4Address {
    pub(super) addr: Ipv4Addr,
    pub(super) prefix_len: u8,
    /// The other end, on a point-to-point interface.
    pub(super) peer: Option<Ipv4Addr>,
}

fn unreadable() -> Error {
    Error::Failed("the routing table cannot be read".to_string())
}

/// The error for a failed call, by its `errno`. The message names the call
/// and the system's reason, never anything secret.
pub(super) fn os_error(call: &str, error: io::Error) -> Error {
    match error.raw_os_error() {
        Some(libc::EEXIST) => Error::AlreadyExists,
        Some(libc::ESRCH | libc::ENXIO | libc::ENODEV | libc::EADDRNOTAVAIL) => Error::NotFound,
        Some(libc::EPERM | libc::EACCES) => Error::PermissionDenied,
        _ => Error::Failed(format!("{call}: {error}")),
    }
}

/// Every IPv4 route in the kernel's table, scoped and cloned ones included.
pub(super) fn table() -> Result<Vec<Route>> {
    parse_table(&dump(libc::AF_INET)?)
}

/// Every IPv6 route in the kernel's table, scoped and cloned ones included.
pub(super) fn table6() -> Result<Vec<Route6>> {
    parse_table6(&dump(libc::AF_INET6)?)
}

/// A dump of the kernel's routes of one address family.
fn dump(family: c_int) -> Result<Vec<u8>> {
    let mut name = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        family,
        libc::NET_RT_DUMP,
        0,
    ];
    let mut size = 0;
    // SAFETY: `name` holds the six numbers the length says, and a null
    // buffer asks only for the size, which the call writes to `size`.
    let status = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            6,
            ptr::null_mut(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(os_error("sysctl", io::Error::last_os_error()));
    }
    // Room for the table to double between the two calls. Should it grow
    // more, the call fails, and so does this: the answer is then unknown.
    let mut bytes = vec![0u8; size.saturating_mul(2).saturating_add(4096)];
    let mut size = bytes.len();
    // SAFETY: `bytes` is a live buffer of `size` bytes for the call to
    // fill, and it writes how many it filled to `size`.
    let status = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            6,
            bytes.as_mut_ptr().cast(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(os_error("sysctl", io::Error::last_os_error()));
    }
    bytes.truncate(size);
    Ok(bytes)
}

/// A plain value copied out of the front of `bytes`, or `None` when they are
/// too few.
fn read<T: Copy>(bytes: &[u8]) -> Option<T> {
    let bytes = bytes.get(..size_of::<T>())?;
    // SAFETY: the bytes cover a whole `T`, every type read here is plain data
    // for which any bytes are valid, and the copy ignores alignment.
    Some(unsafe { ptr::read_unaligned(bytes.as_ptr().cast()) })
}

/// The routes in a dump of the table. Any message that cannot be read makes
/// the whole table unreadable: a route left out could be the one that
/// decides.
pub(super) fn parse_table(bytes: &[u8]) -> Result<Vec<Route>> {
    parse(bytes, inet, dest4)
}

/// [`parse_table`] for a dump of the IPv6 table.
pub(super) fn parse_table6(bytes: &[u8]) -> Result<Vec<Route6>> {
    parse(bytes, inet6, dest6)
}

/// The routes in a dump, whose addresses `address` reads and whose
/// destinations `dest` makes of an address and a netmask.
fn parse<D, A>(
    mut bytes: &[u8],
    address: fn(&[u8]) -> Option<A>,
    dest: fn(A, Option<&[u8]>) -> Option<D>,
) -> Result<Vec<Route<D, A>>> {
    let mut routes = Vec::new();
    while !bytes.is_empty() {
        let length = usize::from(read::<u16>(bytes).ok_or_else(unreadable)?);
        let message = bytes.get(..length).ok_or_else(unreadable)?;
        routes.push(parse_route(message, address, dest)?);
        bytes = &bytes[length..];
    }
    Ok(routes)
}

fn parse_route<D, A>(
    message: &[u8],
    address: fn(&[u8]) -> Option<A>,
    dest: fn(A, Option<&[u8]>) -> Option<D>,
) -> Result<Route<D, A>> {
    let header: libc::rt_msghdr = read(message).ok_or_else(unreadable)?;
    if c_int::from(header.rtm_version) != libc::RTM_VERSION {
        return Err(unreadable());
    }
    let after = message.get(HEADER..).ok_or_else(unreadable)?;
    let addresses = socket_addresses(after, header.rtm_addrs)?;
    let flags = header.rtm_flags;
    let to = addresses[RTAX_DST]
        .and_then(address)
        .ok_or_else(unreadable)?;
    let dest = dest(to, addresses[RTAX_NETMASK]).ok_or_else(unreadable)?;
    let router = if flags & libc::RTF_GATEWAY == 0 {
        None
    } else {
        // A route through a router whose address is of another family is
        // not one this code understands. It is still a route, and leaving
        // it out could hide the one that decides a destination, so the
        // whole table is unreadable instead and every check fails closed.
        let gateway = addresses[RTAX_GATEWAY].and_then(address);
        Some(gateway.ok_or_else(unreadable)?)
    };
    Ok(Route {
        dest,
        index: header.rtm_index,
        router,
        flags,
    })
}

/// The socket addresses after a header, by their place, as `addrs` names
/// them: each is the bytes its length byte counts.
fn socket_addresses(bytes: &[u8], addrs: c_int) -> Result<[Option<&[u8]>; RTAX_MAX]> {
    let mut found = [None; RTAX_MAX];
    let mut at = 0;
    for (place, slot) in found.iter_mut().enumerate() {
        if addrs & (1 << place) == 0 {
            continue;
        }
        let rest = bytes.get(at..).ok_or_else(unreadable)?;
        let length = usize::from(*rest.first().ok_or_else(unreadable)?);
        let padded = padded(length);
        rest.get(..padded).ok_or_else(unreadable)?;
        *slot = Some(&rest[..length]);
        at += padded;
    }
    Ok(found)
}

/// A socket address's length rounded up to four bytes, and four for none.
fn padded(length: usize) -> usize {
    if length == 0 {
        4
    } else {
        length.div_ceil(4) * 4
    }
}

/// The IPv4 address in a whole `sockaddr_in`.
fn inet(address: &[u8]) -> Option<Ipv4Addr> {
    match address {
        [_, family, _, _, a, b, c, d, ..] if c_int::from(*family) == libc::AF_INET => {
            Some(Ipv4Addr::new(*a, *b, *c, *d))
        }
        _ => None,
    }
}

/// The IPv6 address in a whole `sockaddr_in6`.
fn inet6(address: &[u8]) -> Option<Ipv6Addr> {
    let octets: [u8; 16] = address.get(8..24)?.try_into().ok()?;
    (c_int::from(address[1]) == libc::AF_INET6).then(|| octets.into())
}

/// The IPv4 network at `addr` with this netmask, or the one address when
/// there is none.
fn dest4(addr: Ipv4Addr, netmask: Option<&[u8]>) -> Option<Ipv4Net> {
    let mask = netmask.map_or(u32::MAX, mask_of);
    let addr = Ipv4Addr::from(u32::from(addr) & mask);
    Ipv4Net::new(addr, prefix_len(mask)?).ok()
}

/// [`dest4`] for IPv6.
fn dest6(addr: Ipv6Addr, netmask: Option<&[u8]>) -> Option<Prefix> {
    let mask = netmask.map_or(u128::MAX, |netmask| {
        // Cut short, as for IPv4: see `mask_of`.
        let byte = |n| netmask.get(8 + n).copied().unwrap_or(0);
        u128::from_be_bytes(std::array::from_fn(byte))
    });
    let ones = mask.leading_ones();
    // At most 128, so it fits.
    let len = (mask == mask6(ones)).then_some(ones as u8)?;
    Prefix::v6((u128::from(addr) & mask).into(), len)
}

/// The IPv6 mask of a prefix length.
fn mask6(ones: u32) -> u128 {
    u128::MAX.checked_shl(128 - ones).unwrap_or(0)
}

/// The mask in a netmask's address bytes, which may be cut short; the
/// bytes left out are zero. Its family byte means nothing.
fn mask_of(address: &[u8]) -> u32 {
    let mut bytes = [0u8; 4];
    for (n, byte) in bytes.iter_mut().enumerate() {
        *byte = address.get(4 + n).copied().unwrap_or(0);
    }
    u32::from_be_bytes(bytes)
}

/// The prefix length of a mask, or `None` when its ones are not all at the
/// front.
pub(super) fn prefix_len(mask: u32) -> Option<u8> {
    let ones = mask.leading_ones();
    let front = u32::MAX.checked_shl(32 - ones).unwrap_or(0);
    // At most 32, so it fits.
    (mask == front).then_some(ones as u8)
}

fn mask(prefix_len: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(prefix_len))
        .unwrap_or(0)
}

fn sockaddr_in(addr: Ipv4Addr) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_len: size_of::<libc::sockaddr_in>() as u8,
        sin_family: libc::AF_INET as u8,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(addr).to_be(),
        },
        sin_zero: [0; 8],
    }
}

fn sockaddr_in6(addr: Ipv6Addr) -> libc::sockaddr_in6 {
    libc::sockaddr_in6 {
        sin6_len: size_of::<libc::sockaddr_in6>() as u8,
        sin6_family: libc::AF_INET6 as u8,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: addr.octets(),
        },
        sin6_scope_id: 0,
    }
}

/// The plain `sockaddr` that interface requests take, holding `addr`.
fn sockaddr(addr: Ipv4Addr) -> libc::sockaddr {
    // SAFETY: the two are the same size, which `transmute` checks, and a
    // `sockaddr_in` is a `sockaddr` with its data spelt out.
    unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sockaddr_in(addr)) }
}

/// A link-level address naming only the interface with this index.
fn sockaddr_dl(index: u16) -> libc::sockaddr_dl {
    libc::sockaddr_dl {
        sdl_len: size_of::<libc::sockaddr_dl>() as u8,
        sdl_family: libc::AF_LINK as u8,
        sdl_index: index,
        sdl_type: 0,
        sdl_nlen: 0,
        sdl_alen: 0,
        sdl_slen: 0,
        sdl_data: [0; 12],
    }
}

/// The bytes of a plain value, to put in a message.
fn bytes_of<T>(value: &T) -> &[u8] {
    // SAFETY: the slice covers exactly the value, which outlives it, and
    // every type passed here is plain data with no padding read as
    // uninitialised: each is built from zeroed or fully written fields.
    unsafe { std::slice::from_raw_parts((value as *const T).cast(), size_of::<T>()) }
}

/// What is asked of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Change {
    Add,
    Delete,
}

static SEQUENCE: AtomicI32 = AtomicI32::new(1);

/// The route message that adds or deletes the route to `dest` out of the
/// interface with this index, through `router` or straight onto the link,
/// with `flags` besides those the route's shape needs. A route through a
/// router also names its interface, so that the kernel does not pick
/// another; a route onto the link names it as its gateway.
pub(super) fn message(
    change: Change,
    dest: Ipv4Net,
    index: u16,
    router: Option<Ipv4Addr>,
    flags: c_int,
) -> Vec<u8> {
    let host = dest.prefix_len() == 32;
    let host_flag = if host { libc::RTF_HOST } else { 0 };
    let gateway_flag = if router.is_some() {
        libc::RTF_GATEWAY
    } else {
        0
    };
    let flags = all(&[
        flags,
        libc::RTF_UP,
        libc::RTF_STATIC,
        host_flag,
        gateway_flag,
    ]);
    // Each socket address with its `RTA_*` bit, in the order of the bits.
    let mut addresses = vec![(libc::RTA_DST, bytes_of(&sockaddr_in(dest.addr())).to_vec())];
    let gateway = match router {
        Some(router) => bytes_of(&sockaddr_in(router)).to_vec(),
        None => bytes_of(&sockaddr_dl(index)).to_vec(),
    };
    addresses.push((libc::RTA_GATEWAY, gateway));
    if !host {
        let netmask = Ipv4Addr::from(mask(dest.prefix_len()));
        addresses.push((libc::RTA_NETMASK, bytes_of(&sockaddr_in(netmask)).to_vec()));
    }
    if router.is_some() && change == Change::Add {
        addresses.push((libc::RTA_IFP, bytes_of(&sockaddr_dl(index)).to_vec()));
    }
    encode(change, index, flags, addresses)
}

/// The route message that adds or deletes the IPv6 route to `dest`, an
/// address and a prefix length, straight onto the interface with this
/// index: full mode's halves, so always to a network.
pub(super) fn message6(change: Change, dest: (Ipv6Addr, u8), index: u16, flags: c_int) -> Vec<u8> {
    let (addr, prefix_len) = dest;
    let netmask = Ipv6Addr::from(mask6(u32::from(prefix_len)));
    let addresses = vec![
        (libc::RTA_DST, bytes_of(&sockaddr_in6(addr)).to_vec()),
        (libc::RTA_GATEWAY, bytes_of(&sockaddr_dl(index)).to_vec()),
        (libc::RTA_NETMASK, bytes_of(&sockaddr_in6(netmask)).to_vec()),
    ];
    let flags = all(&[flags, libc::RTF_UP, libc::RTF_STATIC]);
    encode(change, index, flags, addresses)
}

/// The route message holding `addresses`, each with its `RTA_*` bit, in the
/// order of the bits.
fn encode(change: Change, index: u16, flags: c_int, addresses: Vec<(c_int, Vec<u8>)>) -> Vec<u8> {
    let addrs = all(&addresses.iter().map(|(bit, _)| *bit).collect::<Vec<_>>());
    let body: Vec<u8> = addresses.into_iter().flat_map(|(_, bytes)| bytes).collect();
    // SAFETY: plain data, for which all zeroes is valid.
    let mut header: libc::rt_msghdr = unsafe { zeroed() };
    header.rtm_msglen = (HEADER + body.len()) as u16;
    header.rtm_version = libc::RTM_VERSION as u8;
    header.rtm_type = match change {
        Change::Add => libc::RTM_ADD,
        Change::Delete => libc::RTM_DELETE,
    } as u8;
    // Read by the kernel only for a scoped route, which this never is.
    header.rtm_index = index;
    header.rtm_flags = flags;
    header.rtm_addrs = addrs;
    header.rtm_seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut message = bytes_of(&header).to_vec();
    message.extend_from_slice(&body);
    message
}

/// Asks the kernel for one change to the table. It answers on the write:
/// `AlreadyExists` when a route to the destination is there already,
/// `NotFound` when there is none to delete.
pub(super) fn change(
    change: Change,
    dest: Ipv4Net,
    index: u16,
    router: Option<Ipv4Addr>,
    flags: c_int,
) -> Result<()> {
    send(&message(change, dest, index, router, flags))
}

/// [`change`] for the IPv6 route of [`message6`].
pub(super) fn change6(
    change: Change,
    dest: (Ipv6Addr, u8),
    index: u16,
    flags: c_int,
) -> Result<()> {
    send(&message6(change, dest, index, flags))
}

fn send(message: &[u8]) -> Result<()> {
    let socket = new_socket(AddressFamily::ROUTE, SocketType::RAW)?;
    // The kernel takes a route message whole or refuses it.
    match rustix::io::write(&socket, message) {
        Ok(_) => Ok(()),
        Err(error) => Err(os_error("route", error.into())),
    }
}

/// A routing socket that hears every notice the kernel sends, of every
/// address family.
pub(super) fn listen() -> Result<OwnedFd> {
    new_socket(AddressFamily::ROUTE, SocketType::RAW)
}

/// The flags or bits in `each`, together.
fn all(each: &[c_int]) -> c_int {
    each.iter().copied().fold(0, BitOr::bitor)
}

/// A new socket, closed in any program this one starts.
fn new_socket(family: AddressFamily, kind: SocketType) -> Result<OwnedFd> {
    let socket =
        rustix::net::socket(family, kind, None).map_err(|e| os_error("socket", e.into()))?;
    fcntl_setfd(&socket, FdFlags::CLOEXEC).map_err(|e| os_error("fcntl", e.into()))?;
    Ok(socket)
}

/// The bytes of a socket address the kernel gave, as many as its length
/// byte says.
///
/// # Safety
///
/// `address` is null or points to a socket address that is valid for its
/// length byte and outlives the slice.
unsafe fn address_bytes<'a>(address: *const libc::sockaddr) -> Option<&'a [u8]> {
    // SAFETY: as the caller promises.
    let length = usize::from(unsafe { address.as_ref() }?.sa_len);
    // SAFETY: as the caller promises.
    Some(unsafe { std::slice::from_raw_parts(address.cast(), length) })
}

/// Every network interface, with its addresses, by name.
pub(super) fn interfaces() -> Result<Vec<Interface>> {
    let mut list = ptr::null_mut();
    // SAFETY: the call writes the head of a list it allocates to `list`.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(os_error("getifaddrs", io::Error::last_os_error()));
    }
    // SAFETY: the list is the one just returned, freed only below.
    let read = unsafe { read_interfaces(list) };
    // SAFETY: the list came from `getifaddrs` and is freed once.
    unsafe { libc::freeifaddrs(list) };
    read
}

/// The interfaces in a list `getifaddrs` returned.
///
/// # Safety
///
/// `list` is a list from `getifaddrs` that has not been freed.
unsafe fn read_interfaces(list: *mut libc::ifaddrs) -> Result<Vec<Interface>> {
    let mut found: BTreeMap<String, Interface> = BTreeMap::new();
    let mut next = list;
    // SAFETY: each entry is valid until the list is freed, which is after
    // this returns, and each address in it is valid for its length byte.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        // SAFETY: the name is a NUL-terminated string in the entry.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) };
        let name = name.to_string_lossy().into_owned();
        let interface = found
            .entry(name.clone())
            .or_insert_with(|| Interface::named(name));
        interface.flags = entry.ifa_flags as c_int;
        // SAFETY: as above.
        let Some(address) = (unsafe { address_bytes(entry.ifa_addr) }) else {
            continue;
        };
        match address.get(1).map(|family| c_int::from(*family)) {
            Some(libc::AF_LINK) => {
                let link: libc::sockaddr_dl = read(address).ok_or_else(unreadable)?;
                interface.index = link.sdl_index;
                // SAFETY: a link entry's data, when there is any, is the
                // interface's `if_data`.
                if let Some(data) = unsafe { entry.ifa_data.cast::<libc::if_data>().as_ref() } {
                    interface.mtu = data.ifi_mtu;
                }
            }
            Some(libc::AF_INET) => {
                let addr = inet(address).ok_or_else(unreadable)?;
                // SAFETY: as above.
                let netmask = unsafe { address_bytes(entry.ifa_netmask) };
                let prefix_len = prefix_len(netmask.map_or(u32::MAX, mask_of));
                let prefix_len = prefix_len.ok_or_else(unreadable)?;
                let point_to_point = entry.ifa_flags as c_int & libc::IFF_POINTOPOINT != 0;
                // SAFETY: as above.
                let peer = unsafe { address_bytes(entry.ifa_dstaddr) }.and_then(inet);
                interface.v4.push(V4Address {
                    addr,
                    prefix_len,
                    peer: peer.filter(|_| point_to_point),
                });
            }
            Some(libc::AF_INET6) => {
                interface.v6.push(read(address).ok_or_else(unreadable)?);
            }
            _ => {}
        }
    }
    Ok(found.into_values().collect())
}

/// A request naming the interface `name`. A name too long for one is no
/// interface's.
fn request<T>(name: &str) -> Result<T> {
    let name = CString::new(name).map_err(|_| Error::NotFound)?;
    let name = name.as_bytes_with_nul();
    let mut field = [0u8; libc::IFNAMSIZ];
    let room = field.get_mut(..name.len()).ok_or(Error::NotFound)?;
    room.copy_from_slice(name);
    // SAFETY: every request type passed here is plain data that starts
    // with the interface's name, for which all zeroes is valid.
    let mut request: T = unsafe { zeroed() };
    // SAFETY: every such request starts with IFNAMSIZ bytes for the name.
    unsafe { ptr::copy_nonoverlapping(field.as_ptr(), (&raw mut request).cast(), field.len()) };
    Ok(request)
}

/// A socket to send interface requests on, for IPv4 or IPv6.
/// Sends the interface request `request` with the ioctl `number`.
fn ioctl<T>(family: AddressFamily, call: &str, number: c_ulong, request: &mut T) -> Result<()> {
    raw_ioctl(family, number, request)?.map_err(|error| os_error(call, error))
}

/// The same, with the kernel's own refusal inside.
fn raw_ioctl<T>(family: AddressFamily, number: c_ulong, request: &mut T) -> Result<io::Result<()>> {
    let socket = new_socket(family, SocketType::DGRAM)?;
    // SAFETY: `request` is a live value of the type the ioctl's number
    // encodes the size of, for the call to read and write.
    let status = unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            number,
            (request as *mut T).cast::<libc::c_void>(),
        )
    };
    Ok(match status {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    })
}

/// Brings the interface up, or takes it down.
pub(super) fn set_up(name: &str, up: bool) -> Result<()> {
    let mut flags: libc::ifreq = request(name)?;
    ioctl(
        AddressFamily::INET,
        "SIOCGIFFLAGS",
        SIOCGIFFLAGS,
        &mut flags,
    )?;
    // SAFETY: the call filled in the flags.
    let before = unsafe { flags.ifr_ifru.ifru_flags };
    let after = if up {
        before | libc::IFF_UP as libc::c_short
    } else {
        before & !(libc::IFF_UP as libc::c_short)
    };
    if after == before {
        return Ok(());
    }
    flags.ifr_ifru.ifru_flags = after;
    ioctl(
        AddressFamily::INET,
        "SIOCSIFFLAGS",
        SIOCSIFFLAGS,
        &mut flags,
    )
}

/// Sets the interface's largest packet size.
pub(super) fn set_mtu(name: &str, mtu: u16) -> Result<()> {
    let mut request: libc::ifreq = request(name)?;
    request.ifr_ifru.ifru_mtu = c_int::from(mtu);
    ioctl(AddressFamily::INET, "SIOCSIFMTU", SIOCSIFMTU, &mut request)
}

/// Gives the interface the address `addr` with this prefix length and, on
/// a point-to-point interface, the other end `peer`.
pub(super) fn add_address(
    name: &str,
    addr: Ipv4Addr,
    prefix_len: u8,
    peer: Option<Ipv4Addr>,
) -> Result<()> {
    let mut request: libc::ifaliasreq = request(name)?;
    request.ifra_addr = sockaddr(addr);
    if let Some(peer) = peer {
        request.ifra_broadaddr = sockaddr(peer);
    }
    request.ifra_mask = sockaddr(Ipv4Addr::from(mask(prefix_len)));
    ioctl(
        AddressFamily::INET,
        "SIOCAIFADDR",
        SIOCAIFADDR,
        &mut request,
    )
}

/// Takes the address `addr` off the interface.
pub(super) fn remove_address(name: &str, addr: Ipv4Addr) -> Result<()> {
    let mut request: libc::ifreq = request(name)?;
    request.ifr_ifru.ifru_addr = sockaddr(addr);
    ioctl(
        AddressFamily::INET,
        "SIOCDIFADDR",
        SIOCDIFADDR,
        &mut request,
    )
}

/// Gives the interface the IPv6 address `addr` with this prefix length, as
/// one nothing is ever sent from.
pub(super) fn add_ipv6_anycast(name: &str, addr: Ipv6Addr, prefix_len: u8) -> Result<()> {
    let mut request: In6Alias = request(name)?;
    request.addr = sockaddr_in6(addr);
    request.mask = sockaddr_in6(mask6(u32::from(prefix_len)).into());
    request.flags = ANYCAST;
    request.lifetimes = [FOR_EVER; 2];
    ioctl(
        AddressFamily::INET6,
        "SIOCAIFADDR_IN6",
        SIOCAIFADDR_IN6,
        &mut request,
    )
}

/// Takes the IPv6 address `address`, as the kernel listed it, off the
/// interface.
pub(super) fn remove_ipv6(name: &str, address: &libc::sockaddr_in6) -> Result<()> {
    let mut request: libc::in6_ifreq = request(name)?;
    request.ifr_ifru.ifru_addr = *address;
    ioctl(
        AddressFamily::INET6,
        "SIOCDIFADDR_IN6",
        SIOCDIFADDR_IN6,
        &mut request,
    )
}

/// Whether IPv6 is turned off for the interface, as an administrator can
/// (`ifconfig <interface> inet6 ifdisabled`): the kernel then sends and takes
/// no IPv6 on it.
pub(super) fn ipv6_off(name: &str) -> Result<bool> {
    let mut info: In6Info = request(name)?;
    match raw_ioctl(AddressFamily::INET6, SIOCGIFINFO_IN6, &mut info)? {
        Ok(()) => Ok(info.flags & IPV6_OFF != 0),
        // Nothing was ever set for IPv6 on it, so it was not turned off: how
        // a device is whose number the kernel has not given out before.
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => Ok(false),
        Err(error) => Err(os_error("SIOCGIFINFO_IN6", error)),
    }
}
