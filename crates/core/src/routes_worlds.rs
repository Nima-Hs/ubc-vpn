//! Made-up machines on made-up networks, for tests of the rules for routes,
//! and a model of how an OS picks a route that shares nothing with the code
//! under test: it looks every address up by the longest prefix.
//!
//! Included by the tests of more than one crate, which bring `Ipv4Net`.

use std::net::Ipv4Addr;

use super::Ipv4Net;

/// A small deterministic generator (xorshift64*).
struct Random(u64);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as u32
    }

    /// A number below `limit`.
    fn below(&mut self, limit: u32) -> u32 {
        self.next() % limit
    }

    fn one_in(&mut self, n: u32) -> bool {
        self.below(n) == 0
    }

    /// An address inside `net`, its ends more often than by chance.
    fn inside(&mut self, net: Ipv4Net) -> Ipv4Addr {
        let (first, last) = (u32::from(net.addr()), u32::from(net.last()));
        match self.below(6) {
            0 => Ipv4Addr::from(first),
            1 => Ipv4Addr::from(last),
            _ => Ipv4Addr::from(first + (u64::from(self.next()) % span(net)) as u32),
        }
    }

    /// A network that holds `addr`, of a length from `from` to 32.
    fn around(&mut self, addr: Ipv4Addr, from: u8) -> Ipv4Net {
        network(addr, from + self.below(33 - u32::from(from)).min(255) as u8)
    }
}

fn span(net: Ipv4Net) -> u64 {
    u64::from(u32::from(net.last())) - u64::from(u32::from(net.addr())) + 1
}

/// The network of `len` bits that holds `addr`.
fn network(addr: Ipv4Addr, len: u8) -> Ipv4Net {
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    Ipv4Net::new(Ipv4Addr::from(u32::from(addr) & mask), len).unwrap()
}

/// One machine, its networks, and what its user chose.
#[derive(Debug, Clone)]
pub(crate) struct World {
    pub(crate) own: Vec<Ipv4Addr>,
    pub(crate) on_link: Vec<Ipv4Net>,
    pub(crate) router: Option<Ipv4Addr>,
    pub(crate) dns: Option<Vec<Ipv4Addr>>,
    pub(crate) gateway: Ipv4Addr,
    pub(crate) subnets: Vec<Ipv4Net>,
}

/// Where the model sends an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Way {
    /// Straight onto a network the machine is on.
    Direct,
    /// To the router.
    Router,
    Tunnel,
    /// Two routes of one length lead different ways.
    Contended,
}

impl World {
    /// The world numbered `seed`: always the same one.
    pub(crate) fn numbered(seed: u64) -> Self {
        let mut random = Random((seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        // Private, carrier and public ranges, for the main network.
        let ranges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
        let others = ["100.64.0.0/10", "203.0.113.0/24", "44.0.0.0/8"];
        let range: Ipv4Net = match random.one_in(3) {
            true => others[random.below(3) as usize],
            false => ranges[random.below(3) as usize],
        }
        .parse()
        .unwrap();
        let base = random.inside(range);
        let len = range.prefix_len().max(8 + random.below(23) as u8);
        let main = network(base, len);
        let mut own = vec![base];
        let mut on_link = vec![main];
        // More networks: inside the main one, around it, or apart from it.
        for _ in 0..random.below(4) {
            let (addr, len) = match random.below(3) {
                0 => (random.inside(main), main.prefix_len()),
                1 => (Ipv4Addr::from(0xac1f_0000 | random.below(1 << 16)), 16),
                _ => (random.inside(main), 8),
            };
            let net = random.around(addr, len);
            own.push(addr);
            if !on_link.contains(&net) {
                on_link.push(net);
            }
        }
        // An address the OS lists but does not use.
        if random.one_in(4) {
            own.push(random.inside(range));
        }
        let anywhere = |random: &mut Random| match random.below(3) {
            0 => random.inside(main),
            1 => on_link[random.below(on_link.len() as u32) as usize].last(),
            _ => Ipv4Addr::from(0xc633_6400 | random.below(256)),
        };
        let router = (!random.one_in(5)).then(|| match random.one_in(5) {
            true => random.inside(range),
            false => random.inside(main),
        });
        let dns = (!random.one_in(8)).then(|| {
            let mut servers = Vec::new();
            for _ in 0..random.below(4) {
                servers.push(match random.one_in(3) {
                    true => router.unwrap_or(base),
                    false => anywhere(&mut random),
                });
            }
            servers
        });
        let gateway = anywhere(&mut random);
        let mut subnets = Vec::new();
        for _ in 0..1 + random.below(4) {
            let net = on_link[random.below(on_link.len() as u32) as usize];
            let needed = [
                gateway,
                router.unwrap_or(base),
                own[random.below(own.len() as u32) as usize],
            ];
            subnets.push(match random.below(8) {
                // Inside a network, part of it or all of it.
                0..=2 => {
                    let addr = random.inside(net);
                    random.around(addr, net.prefix_len())
                }
                // Around one, or anything that overlaps it.
                3 => {
                    let addr = random.inside(net);
                    random.around(addr, 8)
                }
                4 => net,
                // Around, or exactly, something the machine needs.
                5 => {
                    let addr = needed[random.below(3) as usize];
                    random.around(addr, 8)
                }
                6 => {
                    let addr = dns.iter().flatten().next().copied().unwrap_or(base);
                    random.around(addr, 8)
                }
                // Elsewhere.
                _ => {
                    let addr = Ipv4Addr::from(0x8e00_0000 | random.below(1 << 24));
                    random.around(addr, 8)
                }
            });
        }
        Self {
            own,
            on_link,
            router,
            dns,
            gateway,
            subnets,
        }
    }

    /// Where `addr` goes with `subnets` sent through the tunnel, by the
    /// longest prefix. The gateway's own route is not in this table: what it
    /// protects against is what the model is asked.
    pub(crate) fn way(&self, addr: Ipv4Addr, subnets: &[Ipv4Net]) -> Way {
        let longest = |nets: &[Ipv4Net]| {
            let holding = nets.iter().filter(|net| {
                (u32::from(net.addr())..=u32::from(net.last())).contains(&u32::from(addr))
            });
            holding.map(Ipv4Net::prefix_len).max()
        };
        match (longest(subnets), longest(&self.on_link)) {
            (None, None) => Way::Router,
            (None, Some(_)) => Way::Direct,
            (Some(_), None) => Way::Tunnel,
            (Some(tunnel), Some(direct)) if tunnel > direct => Way::Tunnel,
            (Some(tunnel), Some(direct)) if tunnel == direct => Way::Contended,
            (Some(_), Some(_)) => Way::Direct,
        }
    }

    /// Whether `addr` is the first or last address of a network the machine
    /// is on that has such addresses for broadcasts and holds all of `subnet`.
    fn broadcast(&self, addr: Ipv4Addr, subnet: Ipv4Net) -> bool {
        self.on_link.iter().any(|net| {
            net.prefix_len() < 31
                && net.contains(&subnet)
                && (addr == net.addr() || addr == net.last())
        })
    }

    /// Whether `subnet`, its route alone with the gateway's, takes any
    /// address into the tunnel. What is left of a network once others are
    /// taken out of it starts or ends beside one of their ends, so only
    /// addresses near those are looked at.
    fn carries(&self, subnet: Ipv4Net) -> bool {
        let gateway = network(self.gateway, 32);
        let nets = self.on_link.iter().chain([&subnet, &gateway]);
        nets.flat_map(|net| [net.addr(), net.last()]).any(|end| {
            (-6i64..=6).any(|off| {
                let Ok(near) = u32::try_from(i64::from(u32::from(end)) + off) else {
                    return false;
                };
                let near = Ipv4Addr::from(near);
                subnet.contains_addr(near)
                    && near != self.gateway
                    && !self.broadcast(near, subnet)
                    && self.way(near, &[subnet]) == Way::Tunnel
            })
        })
    }

    /// What `subnets` would do to this machine, in words, or nothing. An
    /// address the machine needs is harmed when it was reached directly and
    /// would go through the tunnel. The router is needed wherever it is.
    pub(crate) fn harm(&self) -> Option<String> {
        if self.own.contains(&self.gateway) {
            return Some("the gateway is this machine".to_string());
        }
        for subnet in &self.subnets {
            if self.on_link.contains(subnet) {
                return Some(format!("{subnet} equals a local network"));
            }
            if *subnet == network(self.gateway, 32) {
                return Some(format!("{subnet} is the gateway"));
            }
            if !self.carries(*subnet) {
                return Some(format!("{subnet} carries nothing"));
            }
            let part = |net: &Ipv4Net| net.contains(subnet);
            if self.dns.is_none() && self.on_link.iter().any(part) {
                return Some(format!("{subnet}: its DNS servers are not known"));
            }
        }
        let taken = |addr: Ipv4Addr| self.way(addr, &self.subnets) != self.way(addr, &[]);
        let direct = |addr: Ipv4Addr| self.way(addr, &[]) == Way::Direct;
        if let Some(router) = self.router.filter(|router| taken(*router)) {
            return Some(format!("the router {router}"));
        }
        let needed = self.own.iter().chain([&self.gateway]);
        let mut needed = needed.chain(self.dns.iter().flatten()).copied();
        let harmed = needed.find(|addr| direct(*addr) && taken(*addr));
        harmed.map(|addr| format!("{addr}, which was direct"))
    }
}
