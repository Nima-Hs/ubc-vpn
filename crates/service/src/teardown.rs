//! Removing everything a connection applied. Used by disconnect, by every
//! failure, by the tunnel's own ending, before each connect and at shutdown.

use ubc_vpn_core::protocol::LogLevel;
use ubc_vpn_engine::{CloseMode, Tunnel};
use ubc_vpn_platform::Result;

use crate::session::Machine;

/// What closing does to the session at the gateway. Every teardown logs it
/// off: the service keeps no cookie, so it could not use a session it left
/// alive. Reconnecting will need `KeepSession` for some teardowns, and this
/// is the one place that decides.
const CLOSE: CloseMode = CloseMode::LogOff;

/// The tunnel while it is being torn down. However teardown ends, a panic in
/// one of its steps included, the tunnel is closed with [`CLOSE`] and not
/// merely dropped, which would leave the session alive at the gateway.
struct Closing(Option<Box<dyn Tunnel>>);

impl Closing {
    fn close(&mut self) {
        if let Some(tunnel) = self.0.take() {
            tunnel.close(CLOSE);
        }
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        self.close();
    }
}

impl Machine {
    /// Runs every step, whatever earlier steps did and however far setup
    /// got, and logs each failure. Returns whether the system is known to be
    /// clean: the three catch-all steps, which need no memory of what was
    /// applied, all succeeded.
    pub(crate) fn teardown(&mut self) -> bool {
        // Whatever watches the network for this connection stops.
        self.watching.store(0, std::sync::atomic::Ordering::SeqCst);
        // And its subscription ends now, not at the next network event.
        self.network_watch = None;
        let mut applied = std::mem::take(&mut self.applied);
        let had_some = applied.tunnel.is_some()
            || applied.gateway_route.is_some()
            || !applied.routes.is_empty();
        let mut tunnel = Closing(applied.tunnel.take());
        let logs = self.logs.clone();
        // A step that keeps failing the same way is logged once, so that no
        // number of requests can fill the log with it.
        let step = |what: &'static str, result: Result<()>| {
            if let Err(error) = &result {
                logs.error_about(what, &format!("teardown: {what} failed: {error}"));
            }
            result.is_ok()
        };
        // Full mode first: its halves, then its catch-all, so that every
        // name still goes to the gateway's DNS servers, through the routes
        // kept for them, while the halves go. Each is removed by name here,
        // and again by the catch-all steps below.
        if let Some(tunnel) = &tunnel.0
            && applied.full
        {
            let interface = &tunnel.assigned().interface;
            let removed = self.routes.remove_full_tunnel(interface);
            step("removing the routes for all traffic", removed);
        }
        if applied.catch_all {
            let cleared = self.dns.clear_catch_all_dns();
            step("clearing DNS for every name", cleared);
        }
        // Security rule: no rule sends a name to the gateway's DNS servers
        // once the tunnel no longer routes them. In the other order a lookup
        // would leave by the normal route, and show the name and the DNS
        // server's address to the local network. A clear that fails does not
        // stop the routes going; the teardown then reports it is not clean.
        let dns_clear = step("clearing split DNS", self.dns.clear_split_dns());
        if let Some(tunnel) = &tunnel.0 {
            let interface = &tunnel.assigned().interface;
            let removed = self.routes.remove_tunnel_routes(interface, &applied.routes);
            step("removing the tunnel routes", removed);
        }
        tunnel.close();
        if let (Some(gateway), Some(physical)) = (applied.gateway_route, &applied.physical) {
            let removed = self.routes.remove_gateway_route(gateway, physical);
            step("removing the gateway route", removed);
        }
        let routes_clear = step("removing all routes", self.routes.remove_all());
        // Security rule: full mode's block of DNS outside the tunnel goes
        // last, once nothing sends a name to the tunnel and the tunnel is
        // closed, so no lookup leaves by the local network meanwhile. It is
        // removed whether or not this connection blocked, an earlier run's
        // included; one that stays would leave no name resolving.
        let unblocked = step("unblocking DNS outside the tunnel", self.dns.unblock_dns());
        self.still_blocked = !unblocked;
        // The tunnel is closed and the cookie has no further use. It is
        // left to the cleaning of the log for a short time more, because
        // the client's lines about a connect that failed arrive just now.
        if let Some(hidden) = self.hidden.take() {
            hidden.linger();
        }
        let clean = dns_clear && routes_clear && unblocked;
        // Said only when something had been applied: a teardown before each
        // connect usually finds nothing, and that is not news.
        if had_some && clean {
            let line = "everything applied for the connection was removed";
            self.logs.at(LogLevel::Info, line);
        }
        clean
    }
}
