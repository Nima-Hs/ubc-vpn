//! Shared by the test files: a service running on the platform fake and the
//! engine fake, and a client that speaks the channel in raw lines.
#![allow(
    dead_code,
    unused_imports,
    reason = "each test file uses its own part of this"
)]

mod spy;

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub use ubc_vpn_core::protocol::SetTunnelParams;
pub use ubc_vpn_core::protocol::{ErrorCode, RequestBody, ResponseBody};
pub use ubc_vpn_core::state::{ConnState, TunnelMode};
pub use ubc_vpn_platform::fake::{Fake, Op};
pub use ubc_vpn_platform::{Connection, Error, NetworkEvent, StateDir, UserId};

pub use spy::{Faulty, Spy};
use ubc_vpn_core::VERSION;
use ubc_vpn_core::protocol::{
    ClientKind, ConnectParams, Event, Hello, HelloReply, Outcome, PROTOCOL_VERSION, Request,
    ServerMessage, decode, encode,
};
pub use ubc_vpn_core::protocol::{ErrorInfo, LogCursor, LogLevel, LogLine, LogPage, LogsParams};
use ubc_vpn_core::redact::Secret;
use ubc_vpn_core::routes::RouteSet;
pub use ubc_vpn_engine::fake::{FakeEngine, Script};
use ubc_vpn_platform::fake::paths;
use ubc_vpn_service::{Service, Timeouts};

/// The cookie the pretend gateway accepts. Made up.
pub const COOKIE: &str = "Zq7-made-up-0123456789";
/// Where the pretend gateway lives.
pub const GATEWAY: [u8; 4] = [192, 0, 2, 1];
/// Longer than anything here should take. A regression fails, not hangs.
pub const WAIT: Duration = Duration::from_secs(10);

/// More pages than the whole log could take: the service keeps 600 lines at
/// most, and a page that moves on holds at least one.
pub const MOST_LOG_PAGES: usize = 1_000;

/// Reads a log page by page from the start, using `ask` for the page after a
/// cursor. Tests have no time limit, so a page that repeats would otherwise
/// grow this until the machine runs out of memory. It panics instead when the
/// cursor does not move past where it was, or past [`MOST_LOG_PAGES`].
pub fn read_whole_log(mut ask: impl FnMut(Option<LogCursor>) -> LogPage) -> Vec<LogLine> {
    let mut read = Vec::new();
    let mut after: Option<LogCursor> = None;
    for _ in 0..MOST_LOG_PAGES {
        let page = ask(after);
        if page.lines.is_empty() {
            return read;
        }
        let (run, seq) = (page.run, page.next);
        let was = after.filter(|place| place.run == run);
        let was = was.map_or(0, |place| place.seq);
        assert!(
            seq > was,
            "the log's cursor did not move: {was}, then {seq}"
        );
        after = Some(LogCursor { run, seq });
        read.extend(page.lines);
    }
    panic!("the log did not end within {MOST_LOG_PAGES} pages");
}

pub fn pin(letter: char) -> String {
    format!("pin-sha256:{}=", letter.to_string().repeat(43))
}

/// A policy file pinning the key `letter`, with `extra` fields appended.
pub fn policy(letter: char, extra: &str) -> Option<String> {
    let pin = pin(letter);
    Some(format!(
        r#"{{"gateway":"vpn.example.test","pins":["{pin}"]{extra}}}"#
    ))
}

pub fn user(name: &str) -> UserId {
    name.parse().unwrap()
}

pub fn connect(cookie: &str, addr: [u8; 4], subnets: &[&str], domains: &[&str]) -> RequestBody {
    RequestBody::Connect(ConnectParams {
        cookie: Secret::new(cookie),
        gateway_addr: Ipv4Addr::from(addr),
        routes: RouteSet {
            subnets: subnets.iter().map(|s| s.parse().unwrap()).collect(),
            dns_domains: domains.iter().map(|d| d.to_string()).collect(),
        },
        tunnel: Default::default(),
    })
}

/// A request that connects: the second subnet holds the gateway and the first
/// holds the DNS server the pretend gateway assigns.
pub fn good() -> RequestBody {
    let subnets = ["10.255.0.0/24", "192.0.2.0/24"];
    connect(COOKIE, GATEWAY, &subnets, &["dept.example.test"])
}

/// `connect`, asking for full mode.
pub fn full(subnets: &[&str], domains: &[&str]) -> RequestBody {
    let RequestBody::Connect(params) = connect(COOKIE, GATEWAY, subnets, domains) else {
        unreachable!()
    };
    let tunnel = TunnelMode::Full;
    RequestBody::Connect(ConnectParams { tunnel, ..params })
}

/// `good()` in full mode.
pub fn good_full() -> RequestBody {
    let RequestBody::Connect(params) = good() else {
        unreachable!()
    };
    let tunnel = TunnelMode::Full;
    RequestBody::Connect(ConnectParams { tunnel, ..params })
}

/// A switch of the live tunnel to `mode`.
pub fn set_tunnel(mode: TunnelMode) -> RequestBody {
    RequestBody::SetTunnel(SetTunnelParams { mode })
}

/// The router of [`home_network`].
pub const HOME_ROUTER: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);

/// A typical home machine as the fake plays it: a private home network,
/// 10.200.0.0/24 behind its own router, on the physical adapter, and two
/// host-only networks of a virtual machine program, 172.31.130.0/24 and
/// 172.31.140.0/24, each on an adapter of its own. No global IPv6.
pub fn home_network(fake: &Fake) {
    let own = [
        Ipv4Addr::new(10, 200, 0, 10),
        Ipv4Addr::new(172, 31, 130, 1),
        Ipv4Addr::new(172, 31, 140, 1),
    ];
    fake.set_router(HOME_ROUTER);
    fake.set_local(&own, &["10.200.0.0/24".parse().unwrap()]);
    fake.add_adapter_network("fake-host1", "172.31.130.0/24".parse().unwrap());
    fake.add_adapter_network("fake-host2", "172.31.140.0/24".parse().unwrap());
    fake.set_ipv6(true, false);
}

/// The DNS domain `good()` chooses.
pub fn chosen_domain() -> String {
    let RequestBody::Connect(params) = good() else {
        unreachable!()
    };
    params.routes.dns_domains[0].clone()
}

/// The mode of a connected state.
pub fn mode_of(state: &ConnState) -> TunnelMode {
    match state {
        ConnState::Connected { tunnel } => tunnel.mode,
        other => panic!("not connected: {other:?}"),
    }
}

/// A service on fakes, with its files in a folder of its own.
pub struct Rig {
    pub fake: Fake,
    pub engine: FakeEngine,
    pub spy: Arc<Spy>,
    /// The fake's routes and DNS as the service sees them.
    pub os: Arc<Faulty>,
    pub root: PathBuf,
    pub timeouts: Timeouts,
    pub service: Option<Service>,
}

/// A running service with a valid policy that pins the key `A`, which is the
/// key the pretend gateway presents.
pub fn rig() -> Rig {
    let mut rig = Rig::stopped(policy('A', ""));
    rig.start().unwrap();
    rig
}

impl Rig {
    /// A service that has not started, with `policy` as its policy file.
    pub fn stopped(policy: Option<String>) -> Self {
        Self::scripted(policy, |_| {})
    }

    /// The same, with a pretend gateway that `edit` has changed.
    pub fn scripted(policy: Option<String>, edit: impl FnOnce(&mut Script)) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let unique = (std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst));
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("svc-{unique:?}"));
        std::fs::create_dir_all(root.join("policy")).unwrap();
        if let Some(policy) = policy {
            std::fs::write(root.join("policy/policy.json"), policy).unwrap();
        }
        let fake = Fake::new();
        let mut script = Script::new(pin('A').try_into().unwrap());
        edit(&mut script);
        let engine = FakeEngine::new(script);
        let spy = Arc::new(Spy::new(engine.clone(), fake.clone()));
        let os = Arc::new(Faulty::new(fake.clone()));
        Self {
            fake,
            engine,
            spy,
            os,
            root,
            timeouts: Timeouts::default(),
            service: None,
        }
    }

    pub fn start(&mut self) -> Result<(), String> {
        self.start_with(self.state())
    }

    /// Starts the service on the state folder `state`.
    pub fn start_with(&mut self, state: StateDir) -> Result<(), String> {
        let platform = self.platform();
        let service = Service::start(platform, state, self.spy.clone(), self.timeouts);
        self.service = Some(service?);
        Ok(())
    }

    /// The state folder the service is given. Deliberately not the fake's
    /// `paths.state_dir`, so that a test reading the owner here shows the
    /// service used the folder it was given and no other.
    pub fn state_dir(&self) -> PathBuf {
        self.root.join("given-state")
    }

    pub fn state(&self) -> StateDir {
        StateDir::unchecked(&self.state_dir()).unwrap()
    }

    /// The fake OS, with routes and DNS going through [`Faulty`].
    pub fn platform(&self) -> ubc_vpn_platform::Platform {
        ubc_vpn_platform::Platform {
            routes: self.os.clone(),
            dns: self.os.clone(),
            events: self.os.clone(),
            ..self.fake.platform(&self.root)
        }
    }

    pub fn stop(&mut self) {
        self.service = None;
    }

    pub fn logs(&self) -> Vec<String> {
        self.service.as_ref().unwrap().logs()
    }

    /// Whether nothing is applied and no tunnel is open.
    pub fn is_clean(&self) -> bool {
        self.fake.applied() == Default::default() && !self.engine.tunnel_is_open()
    }

    /// Connects as `name` without saying hello.
    pub fn raw(&self, name: &str) -> Result<Connection, Error> {
        let channel = paths(&self.root).channel_name;
        let conn = self.fake.connect_as(&channel, &user(name))?;
        conn.set_read_timeout(Some(WAIT)).unwrap();
        Ok(conn)
    }

    /// Connects as `name` and completes the handshake.
    pub fn peer(&self, name: &str) -> Peer {
        let conn = self.raw(name).unwrap();
        let hello = Hello {
            protocol_version: PROTOCOL_VERSION,
            client: ClientKind::App,
            client_version: VERSION.to_string(),
        };
        conn.write_line(encode(&hello).unwrap().trim_end()).unwrap();
        let hello = decode(&conn.read_line().unwrap().unwrap()).unwrap();
        Peer {
            conn,
            hello,
            events: VecDeque::new(),
            undone: VecDeque::new(),
            logged: VecDeque::new(),
            lines: Vec::new(),
            id: 0,
        }
    }

    /// Connects as `alice`, makes her the owner, and reads the first state.
    pub fn owner(&self) -> Peer {
        let mut alice = self.peer("alice");
        assert_eq!(alice.ask(RequestBody::Claim), Ok(ResponseBody::Claimed));
        assert_eq!(alice.state(), ConnState::Disconnected);
        alice
    }

    /// One more connection of `alice`'s, who is the owner already, with
    /// the state it is told at once read.
    pub fn owner_again(&self) -> Peer {
        let mut alice = self.peer("alice");
        assert!(alice.hello.owner_claimed);
        alice.state();
        alice
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        // So that a failed test ends, and does not wait on anything held.
        self.engine.release();
        self.spy.release();
        self.stop();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A client after the handshake.
pub struct Peer {
    pub conn: Connection,
    pub hello: HelloReply,
    events: VecDeque<ConnState>,
    /// Why switches of tunnel mode were undone, as said, oldest first.
    undone: VecDeque<ErrorInfo>,
    logged: VecDeque<LogLine>,
    /// Every line received after the handshake, as sent.
    pub lines: Vec<String>,
    id: u32,
}

impl Peer {
    fn read(&mut self) -> Option<ServerMessage> {
        let line = self.conn.read_line().expect("an answer in time")?;
        self.lines.push(line.clone());
        Some(decode(&line).unwrap())
    }

    /// Sends a request and waits for its response, keeping events for later.
    pub fn ask(&mut self, body: RequestBody) -> Result<ResponseBody, ErrorCode> {
        self.ask_why(body).map_err(|error| error.code)
    }

    /// `ask`, with the whole refusal: its code and its message.
    pub fn ask_why(&mut self, body: RequestBody) -> Result<ResponseBody, ErrorInfo> {
        self.id += 1;
        let request = Request { id: self.id, body };
        let line = encode(&request).unwrap();
        self.conn.write_line(line.trim_end()).unwrap();
        loop {
            match self.read().expect("a response before the close") {
                ServerMessage::Event(Event::StateChanged(state)) => self.events.push_back(state),
                ServerMessage::Event(Event::Log(line)) => self.logged.push_back(line),
                ServerMessage::Event(Event::SwitchUndone(why)) => self.undone.push_back(why),
                ServerMessage::Response(response) => {
                    assert_eq!(response.id, self.id);
                    return match response.outcome {
                        Outcome::Ok(body) => Ok(body),
                        Outcome::Error(error) => Err(error),
                    };
                }
            }
        }
    }

    /// The next state event. Log events on the way are kept for `log`.
    pub fn state(&mut self) -> ConnState {
        loop {
            if let Some(state) = self.events.pop_front() {
                return state;
            }
            match self.read() {
                Some(ServerMessage::Event(Event::StateChanged(state))) => return state,
                Some(ServerMessage::Event(Event::Log(line))) => self.logged.push_back(line),
                Some(ServerMessage::Event(Event::SwitchUndone(why))) => self.undone.push_back(why),
                other => panic!("expected a state event, got {other:?}"),
            }
        }
    }

    /// Why the oldest switch of tunnel mode not yet looked at was undone,
    /// if one was. It is said just before the state the undoing left, so
    /// read that state first.
    pub fn undone(&mut self) -> Option<ErrorInfo> {
        self.undone.pop_front()
    }

    /// The next log event. State events on the way are kept for `state`.
    pub fn log(&mut self) -> LogLine {
        loop {
            if let Some(line) = self.logged.pop_front() {
                return line;
            }
            match self.read() {
                Some(ServerMessage::Event(Event::Log(line))) => return line,
                Some(ServerMessage::Event(Event::StateChanged(state))) => {
                    self.events.push_back(state);
                }
                Some(ServerMessage::Event(Event::SwitchUndone(why))) => self.undone.push_back(why),
                other => panic!("expected a log event, got {other:?}"),
            }
        }
    }

    /// The whole log, read page by page from the start.
    pub fn whole_log(&mut self) -> Vec<LogLine> {
        read_whole_log(|after| {
            let Ok(ResponseBody::Logs(page)) = self.ask(RequestBody::Logs(LogsParams { after }))
            else {
                panic!("the owner may read the log");
            };
            page
        })
    }

    /// Sends a connect request and returns the state it ends in.
    pub fn connect_ends(&mut self, body: RequestBody) -> ConnState {
        assert_eq!(self.ask(body), Ok(ResponseBody::Accepted));
        assert_eq!(self.state(), ConnState::Connecting);
        self.state()
    }

    /// Whether the service closed the connection, with nothing left unread.
    pub fn is_closed(&mut self) -> bool {
        matches!(self.conn.read_line(), Ok(None) | Err(Error::Closed))
    }

    /// Whether the service sends nothing for a while.
    pub fn is_quiet(&mut self) -> bool {
        let short = Some(Duration::from_millis(300));
        self.conn.set_read_timeout(short).unwrap();
        let nothing_kept =
            self.events.is_empty() && self.logged.is_empty() && self.undone.is_empty();
        let quiet = nothing_kept && self.conn.read_line() == Err(Error::TimedOut);
        self.conn.set_read_timeout(Some(WAIT)).unwrap();
        quiet
    }
}
