//! What an OS module offers for the parts whose real implementation is not
//! written yet: every operation fails with [`Error::Unsupported`], and every
//! check answers [`Verified::Unknown`].

use std::net::{Ipv4Addr, Ipv6Addr};

use ubc_vpn_core::routes::Ipv4Net;

use crate::{
    Connection, Dns, Error, Ipv6Block, Listener, NetworkEvents, PhysicalNetwork, Result, Routes,
    SplitDns, Subscription, Transport, Verified,
};

// Linux implements every part; only this crate's own tests use the stub there.
#[cfg_attr(
    all(target_os = "linux", not(test)),
    allow(dead_code, reason = "Linux implements every part")
)]
pub(crate) struct Native;

impl Routes for Native {
    fn capture_physical(&self, _gateway: Ipv4Addr) -> Result<PhysicalNetwork> {
        Err(Error::Unsupported)
    }
    fn dns_servers(&self) -> Option<Vec<Ipv4Addr>> {
        None
    }
    fn configure_tunnel(&self, _tunnel: &str, _address: Ipv4Addr, _mtu: u16) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn add_gateway_route(&self, _gateway: Ipv4Addr, _via: &PhysicalNetwork) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn remove_gateway_route(&self, _gateway: Ipv4Addr, _via: &PhysicalNetwork) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn add_tunnel_routes(&self, _tunnel: &str, _subnets: &[Ipv4Net]) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn remove_tunnel_routes(&self, _tunnel: &str, _subnets: &[Ipv4Net]) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn remove_all(&self) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn uses_interface(&self, _dest: Ipv4Addr, _interface: &str) -> Verified {
        Verified::Unknown
    }
    fn full_tunnel_ipv6(&self, _tunnel: &str) -> Result<Ipv6Block> {
        Err(Error::Unsupported)
    }
    fn add_full_tunnel(&self, _tunnel: &str) -> Result<Ipv6Block> {
        Err(Error::Unsupported)
    }
    fn remove_full_tunnel(&self, _tunnel: &str) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn foreign_full_tunnel(&self, _tunnel: &str) -> Result<bool> {
        Err(Error::Unsupported)
    }
    fn uses_interface_v6(&self, _dest: Ipv6Addr, _interface: &str) -> Verified {
        Verified::Unknown
    }
}

impl Dns for Native {
    fn set_split_dns(&self, _tunnel: &str, _dns: &SplitDns) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn clear_split_dns(&self) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn split_dns_matches(&self, _dns: &SplitDns) -> Verified {
        Verified::Unknown
    }
    fn set_catch_all_dns(&self, _resolvers: &[Ipv4Addr]) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn clear_catch_all_dns(&self) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn catch_all_dns_matches(&self, _resolvers: &[Ipv4Addr]) -> Verified {
        Verified::Unknown
    }
    fn foreign_catch_all(&self) -> Result<bool> {
        Err(Error::Unsupported)
    }
    fn block_dns(&self, _tunnel: &str) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn refresh_dns_block(&self, _tunnel: &str) -> Result<()> {
        Err(Error::Unsupported)
    }
    /// Succeeds: there is never a block to remove.
    fn unblock_dns(&self) -> Result<()> {
        Ok(())
    }
    fn dns_block_matches(&self, _tunnel: &str) -> Verified {
        Verified::Unknown
    }
    fn claim_announced(&self, _physical: &PhysicalNetwork) -> Result<()> {
        Err(Error::Unsupported)
    }
}

impl NetworkEvents for Native {
    fn subscribe(&self, _watching: &PhysicalNetwork) -> Result<Subscription> {
        Err(Error::Unsupported)
    }
    fn reports_ipv6_changes(&self) -> bool {
        false
    }
}

impl Transport for Native {
    fn listen(&self, _name: &str) -> Result<Box<dyn Listener>> {
        Err(Error::Unsupported)
    }
    fn connect(&self, _name: &str) -> Result<Connection> {
        Err(Error::Unsupported)
    }
    fn listening(&self, _name: &str) -> Result<bool> {
        Err(Error::Unsupported)
    }
}
