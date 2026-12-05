//! Full mode's DNS block on Linux: an nftables table, over netlink.
//!
//! The table has an owner (`NFT_TABLE_F_OWNER`): the netlink socket held
//! here. No other socket can change it, and the kernel removes it when that
//! socket closes, so it ends with the process however it ends. The socket is
//! closed in any program this one starts, which would otherwise keep it.
//!
//! Three chains judge a packet by the interface it leaves by: one refuses
//! what this machine sends, one what it forwards for a
//! container or a virtual machine, and one drops what left either of them by
//! another interface after all, such as a packet routed again or given
//! another port on the way. Only the tunnel, the loopback interface and
//! software layer-3 tunnels are let through: another VPN's, whose own names
//! go to its own resolver, inside it. Which those are is the kernel's word
//! for each packet's interface, both its kind and its hardware type, never a
//! name, so one made later counts and nothing else does, with one exception:
//! a TAP device that its owner has told to say it has no link layer looks
//! like a tunnel to the rules. The check lists such devices, and the block
//! does not match while there is one. Everything
//! else is refused: cards, modems, bridges, VLANs, pairs, and whatever the
//! kernel gives no kind. No rule looks at whether a connection was open before, so
//! one that was is refused as well.
//!
//! systemd-resolved itself is refused on every port, by the user it runs as,
//! apart from multicast. So a resolver on a port of its own, which the
//! network may announce at any moment, gets no query, and nothing has to
//! notice the announcement.

use std::io;
use std::sync::{Mutex, PoisonError};

use super::dns::resolved;
use super::netlink::{self, Message, Request, Socket, attributes};
use crate::{DNS_PORTS, DnsBlock, Error, Result, Verified};

/// The product's table. Never changes.
pub(super) const TABLE: &str = "ubc-vpn-dns";
/// The loopback interface's number, in every network namespace.
const LOOPBACK: u32 = 1;

const SUBSYSTEM: u16 = 10 << 8;
const NEWTABLE: u16 = SUBSYSTEM;
const GETTABLE: u16 = SUBSYSTEM | 1;
const DELTABLE: u16 = SUBSYSTEM | 2;
const NEWCHAIN: u16 = SUBSYSTEM | 3;
const GETCHAIN: u16 = SUBSYSTEM | 4;
const NEWRULE: u16 = SUBSYSTEM | 6;
const GETRULE: u16 = SUBSYSTEM | 7;
const GETGEN: u16 = SUBSYSTEM | 16;
const BATCH_BEGIN: u16 = 16;
const BATCH_END: u16 = 17;

const FAMILY_INET: u8 = 1;
const OWNED: u32 = 2;

const HOOK_FORWARD: u32 = 2;
const HOOK_OUTPUT: u32 = 3;
const HOOK_POSTROUTING: u32 = 4;
const ACCEPT: u32 = 1;
const DROP: u32 = 0;

/// The packet's outgoing interface, its socket's user, its address family,
/// and what it carries.
const META_OIF: u32 = 5;
const META_OIFTYPE: u32 = 9;
const META_USER: u32 = 10;
const META_FAMILY: u32 = 15;
const META_L4: u32 = 16;
const META_OIFKIND: u32 = 27;
const FAMILY_V4: u8 = 2;
const FAMILY_V6: u8 = 10;
const TCP: u8 = 6;
const UDP: u8 = 17;
const NETWORK_HEADER: u32 = 1;
const TRANSPORT_HEADER: u32 = 2;
const CMP_EQ: u32 = 0;
const CMP_LTE: u32 = 3;
const CMP_GTE: u32 = 5;

/// One expression of a rule: its name and its attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Expr {
    name: &'static str,
    attrs: Vec<u8>,
}

fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
    netlink::attribute(kind, data)
}

fn nested(kind: u16, data: &[u8]) -> Vec<u8> {
    netlink::attribute(kind | 0x8000, data)
}

fn number(kind: u16, value: u32) -> Vec<u8> {
    attr(kind, &value.to_be_bytes())
}

fn name(kind: u16, text: &str) -> Vec<u8> {
    attr(kind, &[text.as_bytes(), &[0]].concat())
}

fn meta(key: u32) -> Expr {
    let attrs = [number(1, 1), number(2, key)].concat();
    let name = "meta";
    Expr { name, attrs }
}

fn cmp(op: u32, value: &[u8]) -> Expr {
    let value = nested(3, &attr(1, value));
    let attrs = [number(1, 1), number(2, op), value].concat();
    let name = "cmp";
    Expr { name, attrs }
}

fn payload(base: u32, offset: u32, len: u32) -> Expr {
    let parts = [
        number(1, 1),
        number(2, base),
        number(3, offset),
        number(4, len),
    ];
    let (name, attrs) = ("payload", parts.concat());
    Expr { name, attrs }
}

fn verdict(code: u32) -> Expr {
    let code = nested(2, &number(1, code));
    let attrs = [number(1, 0), nested(2, &code)].concat();
    let name = "immediate";
    Expr { name, attrs }
}

/// Refuses with "port unreachable", so that the sender fails at once.
fn reject() -> Expr {
    let attrs = [number(1, 2), attr(2, &[1])].concat();
    let name = "reject";
    Expr { name, attrs }
}

/// A chain: its name, where it looks, and how it refuses.
struct Chain {
    name: &'static str,
    hook: u32,
    priority: i32,
    refuse: fn() -> Expr,
    /// Whether the sender is a program here, which has a user.
    local: bool,
}

/// The chains. Last of all, after everything that could still change where
/// a packet goes, comes the one that can only drop.
fn chains() -> Vec<Chain> {
    let dropped: fn() -> Expr = || verdict(DROP);
    let chain = |name, hook, priority, refuse, local| Chain {
        name,
        hook,
        priority,
        refuse,
        local,
    };
    let mut chains = vec![chain("out", HOOK_OUTPUT, 0, reject as fn() -> Expr, true)];
    chains.push(chain("forward", HOOK_FORWARD, 0, reject, false));
    chains.push(chain("last", HOOK_POSTROUTING, 300, dropped, true));
    chains
}

/// Lets a software layer-3 tunnel of `kind` through: both tests are made on
/// each packet's own interface. See [`netlink::Link::software_tunnel`], which
/// is the same rule read from a list.
fn software_tunnel(kind: &str) -> Vec<Expr> {
    // As the kernel holds it, padded.
    let mut name = [0u8; 16];
    name[..kind.len()].copy_from_slice(kind.as_bytes());
    vec![
        meta(META_OIFTYPE),
        cmp(CMP_EQ, &netlink::ARPHRD_NONE.to_ne_bytes()),
        meta(META_OIFKIND),
        cmp(CMP_EQ, &name),
        verdict(ACCEPT),
    ]
}

/// The rules of `chain`, in order, for the tunnel numbered `tunnel` and the
/// user `resolver` that resolved runs as.
fn rules(chain: &Chain, tunnel: u32, resolver: u32) -> Vec<Vec<Expr>> {
    let by = |oif: u32| {
        vec![
            meta(META_OIF),
            cmp(CMP_EQ, &oif.to_ne_bytes()),
            verdict(ACCEPT),
        ]
    };
    let mut rules = vec![by(LOOPBACK), by(tunnel)];
    rules.extend(netlink::SOFTWARE_TUNNELS.map(software_tunnel));
    for port in DNS_PORTS {
        for protocol in [UDP, TCP] {
            rules.push(vec![
                meta(META_L4),
                cmp(CMP_EQ, &[protocol]),
                payload(TRANSPORT_HEADER, 2, 2),
                cmp(CMP_EQ, &port.to_be_bytes()),
                (chain.refuse)(),
            ]);
        }
    }
    // The postrouting chain sees forwarded packets too, which have no user
    // and so never match.
    if chain.local {
        rules.push(vec![
            meta(META_FAMILY),
            cmp(CMP_EQ, &[FAMILY_V4]),
            payload(NETWORK_HEADER, 16, 1),
            cmp(CMP_GTE, &[224]),
            cmp(CMP_LTE, &[239]),
            verdict(ACCEPT),
        ]);
        rules.push(vec![
            meta(META_FAMILY),
            cmp(CMP_EQ, &[FAMILY_V6]),
            payload(NETWORK_HEADER, 24, 1),
            cmp(CMP_EQ, &[255]),
            verdict(ACCEPT),
        ]);
        rules.push(vec![
            meta(META_USER),
            cmp(CMP_EQ, &resolver.to_ne_bytes()),
            (chain.refuse)(),
        ]);
    }
    rules
}

/// What nfnetlink puts in front of every message.
fn request(kind: u16, flags: u16, family: u8, attrs: &[Vec<u8>]) -> Request {
    Request::new(kind, flags, &[family, 0, 0, 0]).with(&attrs.concat())
}

/// The edge of a batch, which is for nf_tables.
fn edge(kind: u16) -> Request {
    Request::new(kind, 0, &[0, 0, 0, 10])
}

/// The messages that add the whole table, after removing the one `replace`
/// says is there.
fn install(tunnel: u32, resolver: u32, replace: bool) -> Vec<Request> {
    let create = netlink::NLM_F_ACK | netlink::NLM_F_CREATE;
    let exclusive = create | netlink::NLM_F_EXCL;
    let mut batch = Vec::new();
    if replace {
        batch.push(delete());
    }
    let table = [name(1, TABLE), number(2, OWNED)];
    batch.push(request(NEWTABLE, exclusive, FAMILY_INET, &table));
    for chain in chains() {
        let hook = [
            number(1, chain.hook),
            attr(2, &chain.priority.to_be_bytes()),
        ];
        let attrs = [
            name(1, TABLE),
            name(3, chain.name),
            nested(4, &hook.concat()),
            number(5, ACCEPT),
            name(7, "filter"),
        ];
        batch.push(request(NEWCHAIN, exclusive, FAMILY_INET, &attrs));
        for rule in rules(&chain, tunnel, resolver) {
            let list: Vec<u8> = rule
                .iter()
                .flat_map(|e| nested(1, &[name(1, e.name), nested(2, &e.attrs)].concat()))
                .collect();
            let attrs = [name(1, TABLE), name(2, chain.name), nested(4, &list)];
            let append = create | netlink::NLM_F_APPEND;
            batch.push(request(NEWRULE, append, FAMILY_INET, &attrs));
        }
    }
    batch
}

pub(super) fn delete() -> Request {
    request(DELTABLE, netlink::NLM_F_ACK, FAMILY_INET, &[name(1, TABLE)])
}

/// The table called `name`, empty, with no owner. For tests.
#[cfg(test)]
pub(super) fn bare_table(table: &str) -> Request {
    let create = netlink::NLM_F_ACK | netlink::NLM_F_CREATE | netlink::NLM_F_EXCL;
    request(
        NEWTABLE,
        create,
        FAMILY_INET,
        &[name(1, table), number(2, 0)],
    )
}

/// The removal of the table called `name`. For tests.
#[cfg(test)]
pub(super) fn delete_table(table: &str) -> Request {
    request(DELTABLE, netlink::NLM_F_ACK, FAMILY_INET, &[name(1, table)])
}

/// One more rule at the end of the first chain, which does nothing. For
/// tests.
#[cfg(test)]
pub(super) fn one_more_rule() -> Request {
    let expr = meta(META_L4);
    let list = nested(1, &[name(1, expr.name), nested(2, &expr.attrs)].concat());
    let attrs = [name(1, TABLE), name(2, "out"), nested(4, &list)];
    let flags = netlink::NLM_F_ACK | netlink::NLM_F_CREATE | netlink::NLM_F_APPEND;
    request(NEWRULE, flags, FAMILY_INET, &attrs)
}

/// Takes the table's chains off their hooks, the table staying. For tests.
#[cfg(test)]
pub(super) fn make_dormant() -> Request {
    let attrs = [name(1, TABLE), number(2, OWNED | 1)];
    request(NEWTABLE, netlink::NLM_F_ACK, FAMILY_INET, &attrs)
}

/// Puts back the chain called `chain` with no rules and, unless `hooked`, on
/// no hook. For tests.
#[cfg(test)]
pub(super) fn remake_chain(chain: &str, hooked: bool) -> Vec<Request> {
    let of = [name(1, TABLE), name(3, chain)];
    let mut attrs = of.to_vec();
    if let Some(found) = chains().iter().find(|c| hooked && c.name == chain) {
        let hook = [
            number(1, found.hook),
            attr(2, &found.priority.to_be_bytes()),
        ];
        attrs.extend([nested(4, &hook.concat()), name(7, "filter")]);
    }
    let create = netlink::NLM_F_ACK | netlink::NLM_F_CREATE;
    vec![
        request(
            SUBSYSTEM | 8,
            netlink::NLM_F_ACK,
            FAMILY_INET,
            &[of[0].clone(), name(2, chain)],
        ),
        request(SUBSYSTEM | 5, netlink::NLM_F_ACK, FAMILY_INET, &of),
        request(NEWCHAIN, create, FAMILY_INET, &attrs),
    ]
}

/// Whether a table called `name` without an owner is there. For tests.
#[cfg(test)]
pub(super) fn is_there_unowned(table: &str) -> bool {
    let socket = Socket::netfilter().expect("a socket");
    let ask = request(GETTABLE, netlink::NLM_F_ACK, FAMILY_INET, &[name(1, table)]);
    let Ok(answers) = socket.exchange(ask) else {
        return false;
    };
    let found = answers
        .iter()
        .find(|m| m.kind == NEWTABLE)
        .expect("a table");
    let attrs = body_attributes(found).expect("attributes");
    find(&attrs, 7).is_none()
}

/// Every table, as `nft flush ruleset` asks. For tests.
#[cfg(test)]
pub(super) fn delete_all() -> Request {
    request(DELTABLE, netlink::NLM_F_ACK, 0, &[])
}

pub(super) fn send(socket: &Socket, batch: Vec<Request>) -> io::Result<()> {
    socket.batch(edge(BATCH_BEGIN), batch, edge(BATCH_END))
}

fn os(error: &io::Error) -> Error {
    match error.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => Error::PermissionDenied,
        _ => Error::Failed(format!("nftables: {error}")),
    }
}

/// The attributes of `kind` in `body`, after the family, as `(kind, data)`.
fn body_attributes(message: &Message) -> io::Result<Vec<(u16, &[u8])>> {
    let after = message.body.get(4..).unwrap_or_default();
    attributes(after)
}

fn find<'a>(attrs: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    attrs
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, data)| *data)
}

fn is_text(data: Option<&[u8]>, text: &str) -> bool {
    data.and_then(|data| data.strip_suffix(&[0])) == Some(text.as_bytes())
}

/// An expression's attributes in one order, those inside others included,
/// so that the kernel's listing and ours compare. `None` when something in
/// it can't be read.
fn canonical(name: &str, attrs: &[u8]) -> Option<Vec<(Vec<u16>, Vec<u8>)>> {
    fn walk(
        name: &str,
        path: &[u16],
        data: &[u8],
        out: &mut Vec<(Vec<u16>, Vec<u8>)>,
    ) -> Option<()> {
        for (kind, data) in attributes(data).ok()? {
            let path = [path, &[kind]].concat();
            let inside = matches!(
                (name, path.as_slice()),
                ("cmp", [3]) | ("immediate", [2] | [2, 2])
            );
            match inside {
                true => walk(name, &path, data, out)?,
                false => out.push((path, data.to_vec())),
            }
        }
        Some(())
    }
    let mut out = Vec::new();
    walk(name, &[], attrs, &mut out)?;
    out.sort();
    Some(out)
}

/// Whether a rule the kernel listed (its expressions) is `rule`.
fn same_rule(listed: &[u8], rule: &[Expr]) -> bool {
    let Ok(elements) = attributes(listed) else {
        return false;
    };
    elements.len() == rule.len()
        && elements.iter().zip(rule).all(|((_, element), expr)| {
            let Ok(parts) = attributes(element) else {
                return false;
            };
            let data = find(&parts, 2).unwrap_or_default();
            is_text(find(&parts, 1), expr.name)
                && canonical(expr.name, data).is_some()
                && canonical(expr.name, data) == canonical(expr.name, &expr.attrs)
        })
}

/// A message's attributes, kept.
type Attrs = Vec<(u16, Vec<u8>)>;

/// Whether the table the kernel lists is exactly the one [`install`] adds,
/// owned by the socket with `port`.
fn exactly(
    table: &Message,
    listed_chains: &[Message],
    listed_rules: &[Message],
    port: u32,
    tunnel: u32,
    resolver: u32,
) -> io::Result<bool> {
    let attrs = body_attributes(table)?;
    let be = |value: u32| Some(value.to_be_bytes().to_vec());
    let is = |data: Option<&[u8]>, value| data.map(<[u8]>::to_vec) == be(value);
    if !is(find(&attrs, 2), OWNED) || !is(find(&attrs, 7), port) {
        return Ok(false);
    }
    let in_table = |messages: &[Message]| -> io::Result<Vec<Attrs>> {
        let mut out = Vec::new();
        for message in messages {
            let attrs = body_attributes(message)?;
            if message.body.first() == Some(&FAMILY_INET) && is_text(find(&attrs, 1), TABLE) {
                let owned = attrs.iter().map(|(kind, data)| (*kind, data.to_vec()));
                out.push(owned.collect());
            }
        }
        Ok(out)
    };
    let get = |attrs: &Attrs, kind| -> Option<Vec<u8>> {
        attrs
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, data)| data.clone())
    };
    let (theirs, rules_listed) = (in_table(listed_chains)?, in_table(listed_rules)?);
    let wanted = chains();
    if theirs.len() != wanted.len() {
        return Ok(false);
    }
    let mut counted = 0;
    for chain in &wanted {
        let named = |attrs: &&Attrs| is_text(get(attrs, 3).as_deref(), chain.name);
        let Some(found) = theirs.iter().find(named) else {
            return Ok(false);
        };
        let hook = get(found, 4).unwrap_or_default();
        let hook = attributes(&hook)?;
        let priority = chain.priority.to_be_bytes();
        let placed = is(find(&hook, 1), chain.hook)
            && find(&hook, 2) == Some(&priority[..])
            && get(found, 5) == be(ACCEPT)
            && is_text(get(found, 7).as_deref(), "filter");
        let of_chain: Vec<Vec<u8>> = rules_listed
            .iter()
            .filter(|attrs| is_text(get(attrs, 2).as_deref(), chain.name))
            .map(|attrs| get(attrs, 4).unwrap_or_default())
            .collect();
        counted += of_chain.len();
        let rules = rules(chain, tunnel, resolver);
        let same = of_chain.len() == rules.len()
            && of_chain.iter().zip(&rules).all(|(l, r)| same_rule(l, r));
        if !placed || !same {
            return Ok(false);
        }
    }
    Ok(counted == rules_listed.len())
}

/// The block, and the socket that owns it while it is installed.
pub(super) struct Block {
    /// The user resolved runs as. Tests give their own.
    resolver: fn() -> Result<u32>,
    held: Mutex<Option<Socket>>,
}

impl Block {
    pub(super) const fn new(resolver: fn() -> Result<u32>) -> Self {
        Self {
            resolver,
            held: Mutex::new(None),
        }
    }

    /// Whether nf_tables answers here, and resolved's user can be told.
    pub(super) fn possible(&self) -> Result<DnsBlock> {
        if !resolved::usable()? {
            return Err(Error::Unsupported);
        }
        (self.resolver)()?;
        let socket = Socket::netfilter().map_err(|_| Error::Unsupported)?;
        let generation = request(GETGEN, netlink::NLM_F_ACK, 0, &[]);
        match socket.exchange(generation) {
            Ok(_) => Ok(DnsBlock::Possible),
            Err(error) => match os(&error) {
                Error::PermissionDenied => Err(Error::PermissionDenied),
                _ => Err(Error::Unsupported),
            },
        }
    }

    pub(super) fn install(&self, tunnel: &str) -> Result<()> {
        let tunnel = super::routes::tunnel(tunnel)?.index;
        let resolver = (self.resolver)()?;
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(socket) = held.as_ref() {
            // One batch, so there is no moment without a block.
            return send(socket, install(tunnel, resolver, true)).map_err(|e| os(&e));
        }
        let socket = Socket::netfilter().map_err(|e| os(&e))?;
        match send(&socket, install(tunnel, resolver, false)) {
            Ok(()) => {
                *held = Some(socket);
                Ok(())
            }
            // Somebody else's table, owned or not, is never touched.
            Err(error) => match table() {
                Ok(Some(_)) => Err(Error::AlreadyExists),
                _ => Err(os(&error)),
            },
        }
    }

    pub(super) fn remove(&self) -> Result<()> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(socket) = held.take() else {
            return Ok(());
        };
        let removed = send(&socket, vec![delete()]);
        // Closing it removes the table whatever came of that.
        drop(socket);
        match removed {
            Err(error) if error.raw_os_error() != Some(libc::ENOENT) => match table() {
                Ok(None) => Ok(()),
                _ => Err(os(&error)),
            },
            _ => Ok(()),
        }
    }

    /// Whether our table is there, as the kernel says now.
    pub(super) fn is_there(&self) -> Result<bool> {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        match held.as_ref() {
            Some(_) => Ok(table().map_err(|e| os(&e))?.is_some()),
            None => Ok(false),
        }
    }

    /// The rules judge each packet's interface, so there is nothing to read
    /// again.
    pub(super) fn refresh(&self, tunnel: &str) -> Result<()> {
        match self.matches(tunnel) {
            Verified::Yes => Ok(()),
            Verified::No => Err(Error::NotFound),
            _ => Err(Error::Failed("the DNS block could not be read".to_string())),
        }
    }

    /// Sends `batch` as the table's owner. For tests.
    #[cfg(test)]
    pub(super) fn as_owner(&self, batch: Vec<Request>) -> io::Result<()> {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        send(held.as_ref().expect("a block"), batch)
    }

    pub(super) fn matches(&self, tunnel: &str) -> Verified {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(socket) = held.as_ref() else {
            return Verified::No;
        };
        let who = || -> Result<(u32, u32)> {
            let port = socket.port().map_err(|e| os(&e))?;
            Ok(((self.resolver)()?, port))
        };
        let read = |tunnel: u32, (resolver, port): (u32, u32)| -> io::Result<bool> {
            let Some(table) = table()? else {
                return Ok(false);
            };
            let (chains, rules) = (dump(GETCHAIN)?, dump(GETRULE)?);
            exactly(&table, &chains, &rules, port, tunnel, resolver)
        };
        in_effect(netlink::links(), tunnel, who, read)
    }
}

/// Whether the block is in effect for `tunnel`, from the machine's `links`,
/// resolved's user and the block's socket port (`who`), and the table read
/// back for the tunnel's index and those (`read`).
///
/// Security rule: `Yes` only when every answer was had and the table is
/// exactly ours. One that could not be had makes it `Unknown`, never `Yes`.
fn in_effect(
    links: io::Result<Vec<netlink::Link>>,
    tunnel: &str,
    who: impl FnOnce() -> Result<(u32, u32)>,
    read: impl FnOnce(u32, (u32, u32)) -> io::Result<bool>,
) -> Verified {
    let Ok(links) = links else {
        return Verified::Unknown;
    };
    let Some(tunnel) = links.iter().find(|link| link.name == tunnel) else {
        return Verified::No;
    };
    if links.iter().any(netlink::Link::disguised) {
        return Verified::No;
    }
    let Ok(who) = who() else {
        return Verified::Unknown;
    };
    match read(tunnel.index, who) {
        Ok(true) => Verified::Yes,
        Ok(false) => Verified::No,
        Err(_) => Verified::Unknown,
    }
}

/// The table with the product's name, whoever owns it.
fn table() -> io::Result<Option<Message>> {
    let socket = Socket::netfilter()?;
    let ask = request(GETTABLE, netlink::NLM_F_ACK, FAMILY_INET, &[name(1, TABLE)]);
    match socket.exchange(ask) {
        Ok(answers) => Ok(answers.into_iter().find(|m| m.kind == NEWTABLE)),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Every chain or rule of the family, which are told apart afterwards.
fn dump(kind: u16) -> io::Result<Vec<Message>> {
    netlink::dump_netfilter(|| request(kind, netlink::NLM_F_DUMP, FAMILY_INET, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUNNEL: u32 = 7;
    const USER: u32 = 990;

    /// What the kernel would list for what [`install`] sends: the same
    /// attributes, the table with its owner.
    fn listed(port: u32) -> (Message, Vec<Message>, Vec<Message>) {
        let (mut tables, mut chains, mut rules) = (Vec::new(), Vec::new(), Vec::new());
        for sent in install(TUNNEL, USER, false) {
            let bytes = sent.finish(1).unwrap();
            let mut message = netlink::messages(&bytes).unwrap().remove(0);
            match message.kind {
                NEWTABLE => {
                    message.body.extend(number(7, port));
                    tables.push(message);
                }
                NEWCHAIN => chains.push(message),
                _ => rules.push(message),
            }
        }
        (tables.remove(0), chains, rules)
    }

    // Security rule: read back, only exactly what was installed counts.
    #[test]
    fn only_exactly_our_table_counts() {
        let (table, chains, rules) = listed(55);
        let check = |table: &Message, chains: &[Message], rules: &[Message], port, tunnel, user| {
            exactly(table, chains, rules, port, tunnel, user).unwrap()
        };
        assert!(check(&table, &chains, &rules, 55, TUNNEL, USER));
        assert!(!check(&table, &chains, &rules, 56, TUNNEL, USER), "owner");
        assert!(!check(&table, &chains, &rules, 55, 8, USER), "tunnel");
        assert!(!check(&table, &chains, &rules, 55, TUNNEL, 1), "user");
        let with_flags = |flags| Message {
            body: [
                vec![1, 0, 0, 0],
                name(1, TABLE),
                number(2, flags),
                number(7, 55),
            ]
            .concat(),
            ..table.clone()
        };
        assert!(check(&with_flags(OWNED), &chains, &rules, 55, TUNNEL, USER));
        let unowned = with_flags(0);
        assert!(
            !check(&unowned, &chains, &rules, 55, TUNNEL, USER),
            "unowned"
        );
        // Owned, but its chains on no hook.
        let dormant = with_flags(OWNED | 1);
        assert!(
            !check(&dormant, &chains, &rules, 55, TUNNEL, USER),
            "dormant"
        );
        for n in 0..chains.len() {
            let mut fewer = chains.clone();
            fewer.remove(n);
            assert!(
                !check(&table, &fewer, &rules, 55, TUNNEL, USER),
                "chain {n}"
            );
        }
        for n in 0..rules.len() {
            let mut fewer = rules.clone();
            fewer.remove(n);
            assert!(
                !check(&table, &chains, &fewer, 55, TUNNEL, USER),
                "rule {n}"
            );
            // One bit of any rule changed.
            let mut changed = rules.clone();
            let last = changed[n].body.len() - 5;
            changed[n].body[last] ^= 1;
            let outcome = exactly(&table, &chains, &changed, 55, TUNNEL, USER);
            assert!(!matches!(outcome, Ok(true)), "rule {n} changed");
        }
        let mut swapped = rules.clone();
        swapped.swap(0, 2);
        assert!(!check(&table, &chains, &swapped, 55, TUNNEL, USER), "order");
        let mut more = rules.clone();
        more.push(rules[0].clone());
        assert!(!check(&table, &chains, &more, 55, TUNNEL, USER), "one more");
        // Somebody else's tables do not count either way.
        let mut theirs = chains[0].clone();
        theirs.body = [vec![1, 0, 0, 0], name(1, "other"), name(3, "out")].concat();
        let mut beside = chains.clone();
        beside.push(theirs);
        assert!(check(&table, &beside, &rules, 55, TUNNEL, USER));
    }

    // Security rule: the block is in effect only as far as every answer
    // says: an answer that cannot be had, whichever, makes it unknown.
    #[test]
    fn the_block_is_in_effect_only_as_far_as_every_answer_says() {
        let tun = |index: u32, name: &str, flags: u32| netlink::Link {
            index,
            name: name.to_string(),
            flags,
            hardware: netlink::ARPHRD_NONE,
            kind: Some("tun".to_string()),
            mtu: None,
            ipv6: false,
        };
        let ours = || vec![tun(TUNNEL, "uvt0", 0)];
        let failed = || io::Error::from_raw_os_error(libc::EIO);
        let who = || -> Result<(u32, u32)> { Ok((USER, 55)) };
        let read = |tunnel: u32, who: (u32, u32)| -> io::Result<bool> {
            assert_eq!((tunnel, who), (TUNNEL, (USER, 55)));
            Ok(true)
        };
        assert_eq!(in_effect(Ok(ours()), "uvt0", who, read), Verified::Yes);
        assert_eq!(
            in_effect(Err(failed()), "uvt0", who, read),
            Verified::Unknown,
            "links"
        );
        let refused = || -> Result<(u32, u32)> { Err(Error::PermissionDenied) };
        assert_eq!(
            in_effect(Ok(ours()), "uvt0", refused, read),
            Verified::Unknown,
            "resolver's user or port"
        );
        let unread = |_: u32, _: (u32, u32)| -> io::Result<bool> { Err(failed()) };
        assert_eq!(
            in_effect(Ok(ours()), "uvt0", who, unread),
            Verified::Unknown,
            "read back"
        );
        let other = |_: u32, _: (u32, u32)| -> io::Result<bool> { Ok(false) };
        assert_eq!(in_effect(Ok(ours()), "uvt0", who, other), Verified::No);
        assert_eq!(
            in_effect(Ok(ours()), "uvt9", who, read),
            Verified::No,
            "none"
        );
        let mut disguised = ours();
        disguised.push(tun(9, "uvt1", netlink::IFF_BROADCAST));
        assert_eq!(
            in_effect(Ok(disguised), "uvt0", who, read),
            Verified::No,
            "disguised"
        );
    }

    // Security rule: both ports, both protocols, in every chain, after no
    // other exception than the loopback and the tunnel.
    #[test]
    fn every_chain_refuses_both_ports_and_protocols() {
        let chains = chains();
        let hooks: Vec<u32> = chains.iter().map(|chain| chain.hook).collect();
        assert_eq!(hooks, [HOOK_OUTPUT, HOOK_FORWARD, HOOK_POSTROUTING]);
        // A program here, or a container, is told at once; the last chain,
        // after which nothing is said, can only drop. Its drop alone would
        // keep forwarded queries in, so no packet test sees the forward
        // chain's refusal.
        let refusals: Vec<Expr> = chains.iter().map(|chain| (chain.refuse)()).collect();
        assert_eq!(refusals, [reject(), reject(), verdict(DROP)], "refusals");
        for chain in &chains {
            let rules = rules(chain, TUNNEL, USER);
            assert_eq!(rules[0][1], cmp(CMP_EQ, &1u32.to_ne_bytes()));
            assert_eq!(rules[1][1], cmp(CMP_EQ, &TUNNEL.to_ne_bytes()));
            // Both tests, in one rule, for each kind.
            for (rule, kind) in rules[2..4].iter().zip([&b"tun"[..], b"wireguard"]) {
                let mut padded = kind.to_vec();
                padded.resize(16, 0);
                let tests = [
                    meta(META_OIFTYPE),
                    cmp(CMP_EQ, &0xfffe_u16.to_ne_bytes()),
                    meta(META_OIFKIND),
                    cmp(CMP_EQ, &padded),
                    verdict(ACCEPT),
                ];
                assert_eq!(rule[..], tests);
            }
            let refused: Vec<(Expr, Expr)> = rules[4..8]
                .iter()
                .map(|rule| (rule[1].clone(), rule[3].clone()))
                .collect();
            for port in [53u16, 853] {
                for protocol in [6, 17] {
                    let wanted = (cmp(CMP_EQ, &[protocol]), cmp(CMP_EQ, &port.to_be_bytes()));
                    assert!(refused.contains(&wanted), "{} {port}", chain.name);
                }
            }
            for rule in &rules[4..8] {
                assert_eq!(rule[4], (chain.refuse)(), "{}", chain.name);
            }
            assert_eq!(rules.len(), if chain.local { 11 } else { 8 });
        }
    }
}
