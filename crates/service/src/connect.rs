//! Setting a connection up, in the one order that is safe. Any step that
//! fails stops the rest; the caller then tears everything down.

use std::sync::mpsc;

use std::net::Ipv4Addr;
use ubc_vpn_core::protocol::{CERTIFICATE_CHANGED, ConnectParams, ErrorCode, LogLevel};
use ubc_vpn_core::routes::{Ipv4Net, LocalConflict, check_against_local, check_assigned_servers};
use ubc_vpn_core::state::{TunnelInfo, TunnelMode};
use ubc_vpn_engine::{Assigned, Cancel, Session, TunnelError};

use ubc_vpn_platform::{Error, Ipv6Block, PhysicalNetwork, SplitDns, TUNNEL_MTU};

use crate::full;
use crate::session::Machine;
use crate::verify::{
    CATCH_ALL_UNCONFIRMED, Confirmed, DNS_UNCONFIRMED, Expected, verify, verify_full,
};
use crate::words::counted;

/// Why setup stopped: the code for the client and a sentence for the user,
/// built only from fixed text and OS errors, so it cannot hold the cookie.
pub(crate) type Failure = (ErrorCode, String);

impl Machine {
    /// Opens the tunnel and applies and verifies its routes and DNS. The
    /// request was validated before it was admitted.
    pub(crate) fn set_up(
        &mut self,
        params: ConnectParams,
        cancel: &Cancel,
    ) -> Result<TunnelInfo, Failure> {
        let ConnectParams {
            cookie,
            gateway_addr,
            routes: chosen,
            tunnel: mode,
        } = params;
        let full = mode == TunnelMode::Full;
        let os =
            |what: &'static str| move |e: Error| (ErrorCode::Internal, format!("{what}: {e}."));
        // The gateway is the policy's. The request names only an address.
        let no_policy = || (ErrorCode::PolicyInvalid, "There is no policy.".to_string());
        let gateway = self.gateway.clone().ok_or_else(no_policy)?;

        // Before the tunnel exists, so this can only be the real network.
        let physical = self.routes.capture_physical(gateway_addr);
        let physical = physical.map_err(os("The current network could not be determined"))?;
        self.applied.physical = Some(physical.clone());
        // Judged against the network the machine is on before the gateway
        // is contacted, so a refused connect sends no cookie anywhere.
        let local = physical.local();
        check_against_local(&chosen.subnets, gateway_addr, &local).map_err(refused_here)?;
        // What full mode needs of this network, also before the gateway is
        // contacted. The rest needs the tunnel.
        if full {
            let refused = full::refuse_here(&physical, &*self.dns);
            refused.map_err(|why| (ErrorCode::RouteRefused, why))?;
        }
        // Watched from before the tunnel exists, so no change is missed; a
        // change during setup ends the connection as soon as it is up.
        self.watch_network(&physical, full)?;

        let (ended, events) = mpsc::channel();
        let session = Session {
            cookie,
            gateway_addr,
        };
        let logs = self.logs.sink(&session.cookie);
        // A connect cancelled by now goes no further: the engine is not
        // asked, and the gateway is never contacted. The disconnect that
        // cancelled it reports how it ended.
        if cancel.is_cancelled() {
            let message = "Connecting was cancelled.";
            return Err((ErrorCode::EngineFailed, message.to_string()));
        }
        self.reaching_the_gateway();
        let opened = self.engine.open(&gateway, &session, cancel, ended, logs);
        // The cookie has no further use here and was never written anywhere.
        // The one copy left is in the log sink the engine was given, which
        // needs it to keep it out of the log for as long as the tunnel runs.
        drop(session);
        // A key the policy does not pin almost always means the gateway's
        // certificate was replaced: the user is told to update.
        let why = |e: TunnelError| match e {
            TunnelError::PinMismatch => (ErrorCode::PinMismatch, CERTIFICATE_CHANGED.to_string()),
            e => (ErrorCode::from(e), e.to_string()),
        };
        let tunnel = opened.map_err(why)?;
        let assigned = tunnel.assigned().clone();
        // Recorded before anything else can fail, so teardown closes it.
        self.applied.tunnel = Some(tunnel);
        let watched = self.watch(events);
        watched.map_err(|e| {
            (
                ErrorCode::Internal,
                format!("No thread for the tunnel: {e}."),
            )
        })?;
        if cancel.is_cancelled() || assigned.gateway_addr != gateway_addr {
            let message = "The tunnel is not connected to the expected address.";
            return Err((ErrorCode::EngineFailed, message.to_string()));
        }
        // What the gateway assigned is judged before anything is applied.
        check_assigned(&assigned, gateway_addr, &physical)?;
        // DNS servers only for split DNS, when the user chose domains, and
        // for full mode, which sends every name to them.
        let servers = match chosen.dns_domains.is_empty() && !full {
            true => Vec::new(),
            false => dns_servers(&assigned.dns, gateway_addr, &physical)?,
        };
        let unusable = |conflict| {
            let why = format!("The gateway assigned a DNS server that cannot be used: {conflict}.");
            (ErrorCode::EngineFailed, why)
        };
        check_assigned_servers(&servers, gateway_addr, &local).map_err(unusable)?;
        // What full mode needs of the tunnel, before anything is applied.
        if full {
            let refused = full::refuse_on(&assigned.interface, &servers, &*self.routes);
            refused.map_err(|why| (ErrorCode::RouteRefused, why))?;
        }
        // The engine created the device and set nothing on it. Its address
        // is set as a single host: the netmask the gateway assigned is never
        // used, since an on-link network on the device would route a subnet
        // the user did not choose into the tunnel. Nothing to undo: the
        // address goes with the device when the tunnel closes.
        let configured =
            self.routes
                .configure_tunnel(&assigned.interface, assigned.address, assigned.mtu);
        configured.map_err(os("The tunnel device could not be configured"))?;

        self.applied.gateway_route = Some(gateway_addr);
        let routed = self.routes.add_gateway_route(gateway_addr, &physical);
        routed.map_err(os("The route to the gateway could not be added"))?;

        // The gateway's DNS servers often lie outside the chosen subnets, so
        // each gets a route of its own through the tunnel; verification
        // then checks it.
        let tunnel = &assigned.interface;
        let dns = (!chosen.dns_domains.is_empty()).then(|| SplitDns {
            resolvers: servers.iter().map(Ipv4Net::addr).collect(),
            domains: chosen.dns_domains.clone(),
        });

        // Only what the user chose, and those DNS servers. The routes the
        // gateway suggests are ignored.
        let routes = [chosen.subnets.clone(), servers.clone()].concat();
        self.applied.routes = routes.clone();
        self.applied.subnets = chosen.subnets.clone();
        self.applied.dns_servers = servers;
        self.applied.dns_domains = chosen.dns_domains.clone();
        let routed = self.routes.add_tunnel_routes(tunnel, &routes);
        routed.map_err(os("The tunnel routes could not be added"))?;

        // Full mode blocks DNS outside the tunnel first, once the tunnel's
        // own routes are there, then adds its halves. Its catch-all goes in
        // beside split DNS, and the local network's own domains are claimed
        // last.
        if full {
            self.block_dns(tunnel)?;
            self.add_halves(tunnel)?;
        }
        if let Some(dns) = &dns {
            self.applied.split_rules = dns.domains.clone();
            let set = self.dns.set_split_dns(tunnel, dns);
            set.map_err(os("Split DNS could not be set"))?;
        }
        if full {
            self.set_catch_all()?;
            self.claim_announced();
        }

        let checked = self.check_applied(|_| Ok(()))?;
        // Counted, not listed: a long list would not fit in one line, and
        // how many is what someone helping the user asks first.
        let dns_servers = routes.len() - chosen.subnets.len();
        let split = match dns.as_ref().map_or(0, |dns| dns.domains.len()) {
            0 => "no split DNS".to_string(),
            domains => format!("split DNS for {}", counted(domains, "domain")),
        };
        let full = match self.applied.ipv6 {
            None => "",
            Some(Ipv6Block::Blocked) => ", full tunnel with IPv6 blocked",
            Some(Ipv6Block::NothingToBlock) => ", full tunnel with no IPv6 to block",
        };
        let line = format!(
            "routes and DNS applied and checked: {}, {}, {split}{full}",
            counted(chosen.subnets.len(), "subnet route"),
            counted(dns_servers, "DNS server route"),
        );
        self.logs.at(LogLevel::Info, &line);
        self.say_unconfirmed(checked, false);
        let lost = || (ErrorCode::Internal, "The connection is not up.".to_string());
        self.tunnel_info().ok_or_else(lost)
    }

    /// What the tunnel carries now, from what was applied, or nothing when
    /// no tunnel is open.
    pub(crate) fn tunnel_info(&self) -> Option<TunnelInfo> {
        let applied = &self.applied;
        let assigned = applied.tunnel.as_ref()?.assigned();
        Some(TunnelInfo {
            interface: assigned.interface.clone(),
            address: assigned.address.to_string(),
            subnets: applied.subnets.clone(),
            dns_domains: applied.dns_domains.clone(),
            mode: match applied.full {
                true => TunnelMode::Full,
                false => TunnelMode::Split,
            },
            forwarded_dns_open: applied.block && applied.forwarded_open,
        })
    }

    /// Routes the gateway's DNS servers through the tunnel, unless they are
    /// already: split DNS and full mode's catch-all name them. A connection
    /// made with no DNS domains, in split mode, has not routed them. They
    /// are judged as at connect, and recorded before they are added.
    pub(crate) fn route_dns_servers(&mut self) -> Result<(), Failure> {
        if !self.applied.dns_servers.is_empty() {
            return Ok(());
        }
        let lost = || (ErrorCode::Internal, "The connection is not up.".to_string());
        let tunnel = self.applied.tunnel.as_ref().ok_or_else(lost)?;
        let assigned = tunnel.assigned().clone();
        let physical = self.applied.physical.clone().ok_or_else(lost)?;
        let gateway = self.applied.gateway_route.ok_or_else(lost)?;
        let servers = dns_servers(&assigned.dns, gateway, &physical)?;
        let local = physical.local();
        let unusable = |conflict| {
            let why = format!("The gateway assigned a DNS server that cannot be used: {conflict}.");
            (ErrorCode::EngineFailed, why)
        };
        check_assigned_servers(&servers, gateway, &local).map_err(unusable)?;
        // Known before they are added, so teardown removes them.
        self.applied.routes.extend(&servers);
        self.applied.dns_servers.clone_from(&servers);
        let routed = self.routes.add_tunnel_routes(&assigned.interface, &servers);
        routed.map_err(|e| {
            let why = format!("The DNS server routes could not be added: {e}.");
            (ErrorCode::Internal, why)
        })
    }

    /// Checks everything applied for the connection, as it is meant to be
    /// now: what [`verify`] checks, then in full mode what [`verify_full`]
    /// checks, then `also`. The DNS servers routed through the tunnel are
    /// handed to every check, so that none takes a server's own host route
    /// for a subnet's.
    pub(crate) fn check_applied(
        &self,
        also: impl FnOnce(&Expected) -> Result<(), String>,
    ) -> Result<Checked, Failure> {
        let lost = || (ErrorCode::Internal, "The connection is not up.".to_string());
        let applied = &self.applied;
        let tunnel = applied.tunnel.as_ref().ok_or_else(lost)?;
        let physical = applied.physical.as_ref().ok_or_else(lost)?;
        let gateway = applied.gateway_route.ok_or_else(lost)?;
        let servers: Vec<Ipv4Addr> = applied.dns_servers.iter().map(Ipv4Net::addr).collect();
        let dns = (!applied.split_rules.is_empty()).then(|| SplitDns {
            resolvers: servers.clone(),
            domains: applied.split_rules.clone(),
        });
        let expected = Expected {
            tunnel: &tunnel.assigned().interface,
            physical,
            gateway,
            address: tunnel.assigned().address,
            subnets: &applied.subnets,
            dns: dns.as_ref(),
            dns_servers: &servers,
        };
        let failed = |why| (ErrorCode::VerificationFailed, why);
        let split = verify(&*self.routes, &*self.dns, &expected).map_err(failed)?;
        let catch_all = match applied.ipv6 {
            Some(ipv6) => {
                // Only this check's reason is logged.
                self.dns.take_dns_block_miss();
                let checked = verify_full(&*self.routes, &*self.dns, &expected, ipv6);
                if checked.is_err() {
                    self.say_block_miss();
                }
                Some(checked.map_err(failed)?)
            }
            None => None,
        };
        also(&expected).map_err(failed)?;
        Ok(Checked { split, catch_all })
    }

    /// Logs why the last check of the block of DNS outside the tunnel did
    /// not answer yes, where the OS says. Nothing when it did.
    ///
    /// The reason is kept in one slot for the whole process. That is safe
    /// because only this worker's thread checks the block, one check at a
    /// time, so the slot holds the reason of the check just made.
    pub(crate) fn say_block_miss(&self) {
        if let Some(why) = self.dns.take_dns_block_miss() {
            let line = format!("the check of the block of DNS outside the tunnel failed: {why}");
            self.logs.warn(&line);
        }
    }

    /// Says which DNS rules read back exactly but could not be confirmed in
    /// use. After a change while connected (`changed`), under the repeat
    /// rule: a change costs the client nothing, so changes asked for again
    /// and again must not fill the log.
    pub(crate) fn say_unconfirmed(&self, checked: Checked, changed: bool) {
        let lines = [
            (checked.split, SPLIT_AFTER_CHANGE, DNS_UNCONFIRMED),
            (
                checked.catch_all.unwrap_or(Confirmed::Fully),
                CATCH_ALL_AFTER_CHANGE,
                CATCH_ALL_UNCONFIRMED,
            ),
        ];
        for (confirmed, about, line) in lines {
            match (confirmed, changed) {
                (Confirmed::Fully, _) => {}
                (Confirmed::DnsUnobservable, true) => {
                    self.logs.at_about(LogLevel::Warn, about, line);
                }
                (Confirmed::DnsUnobservable, false) => self.logs.warn(line),
            }
        }
    }
}

/// What the lines about DNS rules that cannot be confirmed after a change
/// while connected are about, for the repeat rule.
const SPLIT_AFTER_CHANGE: &str = "split DNS after a change while connected";
const CATCH_ALL_AFTER_CHANGE: &str = "DNS for every name after a change while connected";

/// How far the checks of a connection could confirm it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Checked {
    /// Split DNS.
    pub(crate) split: Confirmed,
    /// Full mode's catch-all, in full mode.
    pub(crate) catch_all: Option<Confirmed>,
}

/// Why a connect cannot go ahead on the network the machine is on. A gateway
/// address that is the machine's own is a bad request, as any other address
/// that cannot be a gateway is; the rest are routes refused.
fn refused_here(conflict: LocalConflict) -> Failure {
    match conflict {
        LocalConflict::GatewayIsOwnAddress(_) => (
            ErrorCode::BadRequest,
            format!("The gateway address cannot be used: {conflict}."),
        ),
        _ => (
            ErrorCode::RouteRefused,
            format!("Route refused: {conflict}."),
        ),
    }
}

/// Checks the tunnel's packet size and this machine's address inside it,
/// which are set on the device with admin rights. The address must not be
/// reserved, nor this machine's own, the gateway's, the router's, or that of
/// a DNS server the machine uses.
fn check_assigned(
    assigned: &Assigned,
    gateway: Ipv4Addr,
    physical: &PhysicalNetwork,
) -> Result<(), Failure> {
    let refuse = |why: String| Err((ErrorCode::EngineFailed, why));
    if !TUNNEL_MTU.contains(&assigned.mtu) {
        let mtu = assigned.mtu;
        return refuse(format!(
            "The gateway assigned a packet size that cannot be used: {mtu}."
        ));
    }
    let addr = assigned.address;
    let reserved = Ipv4Net::new(addr, 32).map_or(true, |host| host.is_reserved());
    let taken = addr == gateway
        || Some(addr) == physical.next_hop()
        || physical.dns_servers().is_some_and(|s| s.contains(&addr))
        || physical.own_addresses().contains(&addr);
    if reserved || taken {
        return refuse(format!(
            "The gateway assigned this computer an address that cannot be used: {addr}."
        ));
    }
    Ok(())
}

/// The most DNS servers a gateway may assign. A real one assigns two or
/// three; each becomes a route, so the number is not the gateway's to choose.
pub(crate) const MAX_DNS_SERVERS: usize = 4;

/// The routes for the DNS servers the gateway assigned, each one host. The
/// gateway chose them, but the routes are added with this machine's admin
/// rights, so the list is not trusted: duplicates are dropped, and the
/// connect fails if there are too many, or if one could not be a DNS server
/// behind the tunnel: a reserved address such as loopback, the gateway's own
/// address, or the router of the physical network.
pub(crate) fn dns_servers(
    assigned: &[Ipv4Addr],
    gateway: Ipv4Addr,
    physical: &PhysicalNetwork,
) -> Result<Vec<Ipv4Net>, Failure> {
    let refuse = |why: String| Err((ErrorCode::EngineFailed, why));
    let mut servers = Vec::new();
    for addr in assigned {
        let host = Ipv4Net::new(*addr, 32)
            .ok()
            .filter(|host| !host.is_reserved());
        let local = *addr == gateway || Some(*addr) == physical.next_hop();
        match host {
            Some(host) if !local && !servers.contains(&host) => servers.push(host),
            Some(_) if !local => {}
            _ => {
                return refuse(format!(
                    "The gateway assigned a DNS server that cannot be used: {addr}."
                ));
            }
        }
        // Checked as the list grows, so a long list costs nothing to refuse.
        if servers.len() > MAX_DNS_SERVERS {
            return refuse(format!(
                "The gateway assigned more than {MAX_DNS_SERVERS} DNS servers."
            ));
        }
    }
    Ok(servers)
}
