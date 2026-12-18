//! The fake's DNS: the split DNS and the catch-all its calls leave in
//! effect.

use std::net::Ipv4Addr;

use super::{Fake, Op};
use crate::{Dns, DnsBlock, Error, PhysicalNetwork, Result, SplitDns, Verified};

impl Dns for Fake {
    fn set_split_dns(&self, tunnel: &str, dns: &SplitDns) -> Result<()> {
        self.run(Op::SetSplitDns, |applied| {
            applied.split_dns = Some((tunnel.to_string(), dns.clone()));
            applied.announced_claimed = false;
        })
    }

    /// Removes the catch-all too, as the contract says.
    fn clear_split_dns(&self) -> Result<()> {
        self.run(Op::ClearSplitDns, |applied| {
            applied.split_dns = None;
            applied.catch_all_dns = None;
            applied.announced_claimed = false;
        })
    }

    fn split_dns_matches(&self, dns: &SplitDns) -> Verified {
        let (state, outcome) = self.start(Op::VerifyDns);
        if outcome.is_err() {
            return Verified::Unknown;
        }
        match &state.applied.split_dns {
            Some((_, set)) if set == dns => state.confirmed(Op::VerifyDns),
            _ => Verified::No,
        }
    }

    /// Told to fail, it sets the catch-all first, as an OS that failed after
    /// writing the rule would.
    fn set_catch_all_dns(&self, resolvers: &[Ipv4Addr]) -> Result<()> {
        let (mut state, outcome) = self.start(Op::SetCatchAllDns);
        if state.foreign_catch_all {
            return outcome.and(Err(Error::AlreadyExists));
        }
        if resolvers.is_empty() {
            return outcome.and(Err(Error::InvalidInput));
        }
        state.applied.catch_all_dns = Some(resolvers.to_vec());
        state.applied.announced_claimed = false;
        outcome
    }

    fn clear_catch_all_dns(&self) -> Result<()> {
        self.run(Op::ClearCatchAllDns, |applied| {
            applied.catch_all_dns = None;
            applied.announced_claimed = false;
        })
    }

    fn catch_all_dns_matches(&self, resolvers: &[Ipv4Addr]) -> Verified {
        let (state, outcome) = self.start(Op::VerifyCatchAllDns);
        if outcome.is_err() {
            return Verified::Unknown;
        }
        match &state.applied.catch_all_dns {
            Some(set) if set == resolvers && !state.foreign_catch_all => {
                state.confirmed(Op::VerifyCatchAllDns)
            }
            _ => Verified::No,
        }
    }

    fn foreign_catch_all(&self) -> Result<bool> {
        let (state, outcome) = self.start(Op::ForeignCatchAll);
        outcome?;
        Ok(state.foreign_catch_all)
    }

    fn dns_block_possible(&self) -> Result<DnsBlock> {
        let (state, outcome) = self.start(Op::DnsBlockPossible);
        outcome?;
        Ok(match (state.other_port, state.forwarded_open) {
            (true, _) => DnsBlock::OtherPort,
            (false, true) => DnsBlock::ForwardedNotBlocked,
            (false, false) => DnsBlock::Possible,
        })
    }

    /// Told to fail, it leaves things as they are: whole or not at all.
    fn block_dns(&self, tunnel: &str) -> Result<()> {
        let (mut state, outcome) = self.start(Op::BlockDns);
        outcome?;
        if state.absent.contains(tunnel) {
            return Err(Error::NotFound);
        }
        if state.foreign_block {
            return Err(Error::AlreadyExists);
        }
        state.applied.dns_block = Some(tunnel.to_string());
        state.dns_block_tampered = false;
        Ok(())
    }

    /// Told to fail, it leaves the block as it is.
    fn refresh_dns_block(&self, tunnel: &str) -> Result<()> {
        let (state, outcome) = self.start(Op::RefreshDnsBlock);
        outcome?;
        if state.applied.dns_block.as_deref() != Some(tunnel) {
            return Err(Error::NotFound);
        }
        if state.foreign_block {
            return Err(Error::AlreadyExists);
        }
        Ok(())
    }

    fn unblock_dns(&self) -> Result<()> {
        let (mut state, outcome) = self.start(Op::UnblockDns);
        outcome?;
        if state.applied.announced_claimed {
            return Err(Error::InvalidInput);
        }
        if state.applied.dns_block.take().is_some() {
            state.dns_block_gaps += 1;
        }
        Ok(())
    }

    fn dns_block_matches(&self, tunnel: &str) -> Verified {
        let (mut state, outcome) = self.start(Op::VerifyDnsBlock);
        if outcome.is_err() {
            state.dns_block_miss = Some("the fake could not read its block".to_string());
            return Verified::Unknown;
        }
        let whole = state.applied.dns_block.as_deref() == Some(tunnel)
            && !state.foreign_block
            && !state.dns_block_tampered
            && !state.absent.contains(tunnel);
        let stale = state.stale_block_miss.clone();
        state.dns_block_miss = if whole {
            stale
        } else {
            Some("the fake's block is not whole".to_string())
        };
        match whole {
            true => Verified::Yes,
            false => Verified::No,
        }
    }

    fn take_dns_block_miss(&self) -> Option<String> {
        self.state().dns_block_miss.take()
    }

    fn claim_announced(&self, _physical: &PhysicalNetwork) -> Result<()> {
        let (mut state, outcome) = self.start(Op::ClaimAnnounced);
        outcome?;
        if state.applied.dns_block.is_none() || state.applied.catch_all_dns.is_none() {
            return Err(Error::NotFound);
        }
        state.applied.announced_claimed = true;
        Ok(())
    }
}
