//! The routes against a real Wintun adapter. They need an elevated process
//! and the library CI downloads; without them they are skipped with a
//! message, unless `UBC_VPN_REQUIRE_ELEVATED` is set, as it is in CI.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use ubc_vpn_core::routes::Ipv4Net;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
    DeleteUnicastIpAddressEntry, GetIpInterfaceEntry, InitializeIpForwardEntry,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, IpDadStatePreferred};

use super::routes::{
    WinRoutes, addr_of, address_table, best_route, checked, luid, prefix_of, routes_of,
    up_interfaces, v4, v6, value,
};
use super::wintun::Wintun;
use crate::journal::Prefix;
use crate::suite::{self, Foreign};
use crate::{Error, Routes, Verified};

pub(super) fn skip(what: &str) {
    let required = std::env::var_os("UBC_VPN_REQUIRE_ELEVATED").is_some();
    assert!(!required, "{what}, and this run requires it");
    println!("SKIPPED: {what}");
}

/// CI searches the log for these lines to prove the tests that can be
/// skipped ran.
pub(super) fn ran(test: &str) {
    ubc_vpn_test_lines::whole_line!("RAN: {test}");
}

/// One routing test at a time: they share the gateway's address and the
/// machine's one routing table.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) fn turn() -> std::sync::MutexGuard<'static, ()> {
    TURN.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The last step a routing test reached, for the watchdog's message.
static STEP: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Notes the step a routing test is at, in the log and for the watchdog.
pub(super) fn step(what: &str) {
    eprintln!("STEP: {what}");
    *STEP
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = what.to_string();
}

/// How long all the tests in one process that make adapters may take
/// together: the routing tests and the DNS block's, with the shared check,
/// about six minutes on a runner.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(600);

/// The child process the crash test started, so the watchdog can end it.
static CHILD_PROCESS: std::sync::Mutex<Option<std::process::Child>> = std::sync::Mutex::new(None);

/// Every destination the routing tests use. Nothing else is ever touched.
const TEST_RANGES: [&str; 4] = [
    "192.0.2.0/24",
    "198.51.100.0/24",
    "198.18.0.0/24",
    "203.0.113.0/24",
];

/// Removes every route to a test destination, through any interface, and
/// every route this product's journals name. Used when a test ends, however
/// it ends.
fn scrub(dirs: &[PathBuf]) {
    for dir in dirs {
        let _ = WinRoutes::unchecked(dir).remove_all();
    }
    let ranges = TEST_RANGES.map(|range| range.parse::<Ipv4Net>().expect("a range"));
    for row in super::routes::route_table().unwrap_or_default() {
        let dest = super::routes::row_dest(&row);
        if dest.is_some_and(|dest| ranges.iter().any(|range| range.contains(&dest))) {
            // SAFETY: the row came from the system's own table.
            let _ = unsafe { DeleteIpForwardEntry2(&row) };
        }
    }
}

/// Removes, when dropped, what a test may have left: its routes, and the
/// crash test's child and adapter.
pub(super) struct Cleanup(pub(super) Vec<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(mut child) = CHILD_PROCESS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
        scrub(&self.0);
    }
}

/// Ends the whole test run, saying where, if a routing test is stuck: a
/// stuck system call cannot be interrupted any other way. Before it does,
/// it ends the crash test's child and removes the tests' routes. An adapter
/// left behind belongs to a process that is gone, and Wintun removes such
/// adapters the next time one is created.
fn watchdog() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::thread::spawn(|| {
            std::thread::sleep(DEADLINE);
            let step = STEP
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            eprintln!("HUNG: a routing test is stuck at: {step}");
            drop(Cleanup(Vec::new()));
            std::process::exit(101);
        });
    });
}

pub(super) fn wintun() -> Option<Wintun> {
    watchdog();
    let loaded = Wintun::load();
    if loaded.is_none() {
        skip("no Wintun library was provided (UBC_VPN_TEST_WINTUN)");
    }
    loaded
}

/// A journal folder of the test's own.
pub(super) fn state_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ubc-vpn-routes-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Changes routes and addresses as somebody other than the product: through
/// the same API, but recorded nowhere.
pub(super) struct Outsider;

impl Outsider {
    fn row(interface: &str, net: Ipv4Net) -> MIB_IPFORWARD_ROW2 {
        let luid = luid(interface).expect("the interface");
        // The interface's usual router, when the default route uses it.
        let default =
            WinRoutes::unchecked(&state_dir("probe")).capture_physical(Ipv4Addr::new(192, 0, 2, 1));
        let hop = default
            .ok()
            .filter(|physical| physical.interface() == interface)
            .and_then(|physical| physical.next_hop())
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        // SAFETY: plain data for which all zeroes is valid; then initialised.
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        // SAFETY: the pointer is to a valid row.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid.Value = luid;
        row.DestinationPrefix.Prefix = v4(net.addr());
        row.DestinationPrefix.PrefixLength = net.prefix_len();
        row.NextHop = v4(hop);
        row
    }
}

impl Foreign for Outsider {
    fn add_route(&self, interface: &str, net: Ipv4Net) {
        // SAFETY: the row is valid and initialised.
        checked(unsafe { CreateIpForwardEntry2(&Self::row(interface, net)) }).expect("add a route");
    }

    fn remove_route(&self, interface: &str, net: Ipv4Net) {
        // SAFETY: the row is valid and initialised.
        let removed = checked(unsafe { DeleteIpForwardEntry2(&Self::row(interface, net)) });
        assert!(
            matches!(removed, Ok(()) | Err(Error::NotFound)),
            "{removed:?}"
        );
    }

    fn add_address(&self, interface: &str, address: Ipv4Addr) {
        // SAFETY: plain data for which all zeroes is valid; then initialised.
        let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
        // SAFETY: the pointer is to a valid row.
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid.Value = luid(interface).expect("the interface");
        row.Address = v4(address);
        row.OnLinkPrefixLength = 24;
        row.DadState = IpDadStatePreferred;
        // SAFETY: the row is valid and initialised.
        checked(unsafe { CreateUnicastIpAddressEntry(&row) }).expect("add an address");
    }

    fn addresses(&self, interface: &str) -> Vec<Ipv4Addr> {
        let luid = luid(interface).expect("the interface");
        let rows = address_table().expect("the address table");
        let ours = rows.iter().filter(|row| value(&row.InterfaceLuid) == luid);
        ours.filter_map(|row| addr_of(&row.Address)).collect()
    }

    fn add_route_v6(&self, interface: &str, dest: Ipv6Addr, prefix_len: u8) {
        let row = foreign_v6(interface, dest, prefix_len);
        // SAFETY: the row is valid and initialised.
        checked(unsafe { CreateIpForwardEntry2(&row) }).expect("add an IPv6 route");
    }

    fn remove_route_v6(&self, interface: &str, dest: Ipv6Addr, prefix_len: u8) {
        let row = foreign_v6(interface, dest, prefix_len);
        // SAFETY: the row is valid and initialised.
        checked(unsafe { DeleteIpForwardEntry2(&row) }).expect("remove an IPv6 route");
    }

    fn add_address_v6(&self, interface: &str, address: Ipv6Addr) {
        let row = ipv6_address(interface, address);
        // SAFETY: the row is valid and initialised.
        checked(unsafe { CreateUnicastIpAddressEntry(&row) }).expect("add an IPv6 address");
    }

    fn remove_address_v6(&self, interface: &str, address: Ipv6Addr) {
        let row = ipv6_address(interface, address);
        // SAFETY: the row is valid and initialised.
        checked(unsafe { DeleteUnicastIpAddressEntry(&row) }).expect("remove an IPv6 address");
    }

    /// Only a test adapter's link: its Wintun session is ended or started
    /// again.
    fn set_link(&self, interface: &str, up: bool) {
        super::wintun::set_link(interface, up);
    }

    fn bind_ipv6(&self, interface: &str, on: bool) {
        let verb = if on { "Enable" } else { "Disable" };
        let script = format!("{verb}-NetAdapterBinding -Name '{interface}' -ComponentID ms_tcpip6");
        let done = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .expect("powershell");
        assert!(
            done.status.success(),
            "{verb} IPv6 on {interface}: {}",
            String::from_utf8_lossy(&done.stderr)
        );
    }
}

/// An IPv6 route through `interface`, with no next hop, that is not the
/// product's.
pub(super) fn foreign_v6(interface: &str, dest: Ipv6Addr, len: u8) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: plain data for which all zeroes is valid; then initialised.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    // SAFETY: the pointer is to a valid row.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid.Value = luid(interface).expect("the interface");
    row.DestinationPrefix.Prefix = v6(dest);
    row.DestinationPrefix.PrefixLength = len;
    row.NextHop = v6(Ipv6Addr::UNSPECIFIED);
    row
}

/// A global IPv6 address on `interface`, as another program would add it.
fn ipv6_address(interface: &str, address: Ipv6Addr) -> MIB_UNICASTIPADDRESS_ROW {
    // SAFETY: plain data for which all zeroes is valid; then initialised.
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: the pointer is to a valid row.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid.Value = luid(interface).expect("the interface");
    row.Address = v6(address);
    row.OnLinkPrefixLength = 64;
    row.DadState = IpDadStatePreferred;
    row
}

// The shared rules, on the device that ships.
#[test]
fn passes_the_shared_route_suite_on_a_wintun_adapter() {
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let tunnel = "ubc-vpn-suite0";
    let dir = state_dir("suite");
    // Dropped in reverse: the routes go first, then the adapter.
    let _adapter = wintun.adapter(tunnel);
    let _cleanup = Cleanup(vec![dir.clone()]);
    let routes = WinRoutes::unchecked(&dir);
    step("check_configure_tunnel");
    suite::check_configure_tunnel(&routes, &Outsider, tunnel);
    step("check_routes");
    suite::check_routes(&routes, tunnel);
    step("check_route_ownership");
    let restarted = || Box::new(WinRoutes::unchecked(&dir)) as Box<dyn Routes>;
    suite::check_route_ownership(&routes, &restarted, &Outsider, tunnel);
    ran("routes");
}

/// Gives the adapter `name` one more DNS server, as an administrator would.
fn add_dns_server(name: &str, family: &str, server: &str) {
    let done = Command::new("netsh")
        .args(["interface", family, "add", "dnsservers"])
        .args([name, server, "validate=no"])
        .status()
        .expect("netsh");
    assert!(done.success(), "netsh: {done}");
}

// The DNS servers of an adapter that is up are the machine's, those of one
// that is down are not, and a resolver on this machine, over IPv6 here, makes
// them unknown.
#[test]
fn the_dns_servers_of_adapters_that_are_up_are_known() {
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let (one, two) = ("ubc-vpn-dns0", "ubc-vpn-dns1");
    let dir = state_dir("dns-servers");
    let _one = wintun.adapter(one);
    let mut two_adapter = wintun.adapter(two);
    let _cleanup = Cleanup(vec![dir.clone()]);
    let routes = WinRoutes::unchecked(&dir);
    for (n, adapter) in [(21, one), (22, two)] {
        let address = Ipv4Addr::new(198, 18, 0, n);
        routes.configure_tunnel(adapter, address, 1400).unwrap();
    }
    add_dns_server(one, "ipv4", "198.18.0.53");
    add_dns_server(one, "ipv4", "198.18.0.54");
    add_dns_server(two, "ipv4", "198.18.0.55");
    let known = || routes.dns_servers();
    let has = |last| known().map(|all| all.contains(&Ipv4Addr::new(198, 18, 0, last)));
    let captured = routes
        .capture_physical(Ipv4Addr::new(192, 0, 2, 1))
        .unwrap();
    step("DNS servers of two adapters that are up");
    assert_eq!([53, 54, 55].map(has), [Some(true); 3], "{:?}", known());
    assert_eq!(captured.dns_servers().map(<[_]>::to_vec), known());

    step("one adapter down");
    two_adapter.end_session();
    let luid = luid(two).unwrap();
    let is_up = || up_interfaces().expect("the interfaces").contains(&luid);
    let started = std::time::Instant::now();
    while is_up() && started.elapsed() < std::time::Duration::from_secs(15) {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    assert!(!is_up(), "the adapter is still up");
    let down = [Some(true), Some(true), Some(false)];
    assert_eq!([53, 54, 55].map(has), down, "{:?}", known());

    step("no server on an adapter with a default route");
    let default: Ipv4Net = "0.0.0.0/0".parse().unwrap();
    let mut row = Outsider::row(one, default);
    // Never the one that is used.
    row.Metric = 9000;
    for server in ["198.18.0.53", "198.18.0.54"] {
        let args = ["interface", "ipv4", "delete", "dnsservers", one, server];
        let done = Command::new("netsh").args(args).status().expect("netsh");
        assert!(done.success(), "netsh: {done}");
    }
    assert!(
        known().is_some(),
        "an adapter with no server and no default route"
    );
    // SAFETY: the row is valid and initialised.
    checked(unsafe { CreateIpForwardEntry2(&row) }).expect("a default route");
    let with_default = known();
    // SAFETY: as above.
    let _ = unsafe { DeleteIpForwardEntry2(&row) };
    assert_eq!(with_default, None);

    step("a resolver on this machine, at each kind of address");
    for (family, server) in [("ipv6", "::1"), ("ipv4", "198.18.0.21")] {
        add_dns_server(one, family, server);
        assert_eq!(known(), None, "{server}");
        let args = ["interface", family, "delete", "dnsservers", one, server];
        let done = Command::new("netsh").args(args).status().expect("netsh");
        assert!(done.success(), "netsh: {done}");
        assert!(known().is_some(), "{server} gone");
    }
    ran("dns servers");
}

// A subnet inside a wider network the machine is on (a made-up one, on a
// second adapter) goes through the tunnel and takes nothing else with it.
#[test]
fn a_route_inside_a_local_network_takes_only_its_own_addresses() {
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let (tunnel, wide) = ("ubc-vpn-inside0", "ubc-vpn-inside1");
    let dir = state_dir("inside");
    let _tunnel = wintun.adapter(tunnel);
    let _wide = wintun.adapter(wide);
    let _cleanup = Cleanup(vec![dir.clone()]);
    let routes = WinRoutes::unchecked(&dir);
    routes
        .configure_tunnel(tunnel, Ipv4Addr::new(203, 0, 113, 7), 1400)
        .unwrap();
    // SAFETY: plain data for which all zeroes is valid; then initialised.
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: the pointer is to a valid row.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid.Value = luid(wide).expect("the interface");
    row.Address = v4(Ipv4Addr::new(198, 18, 1, 2));
    row.OnLinkPrefixLength = 16;
    row.DadState = IpDadStatePreferred;
    // SAFETY: the row is valid and initialised.
    checked(unsafe { CreateUnicastIpAddressEntry(&row) }).expect("add an address");
    step("check_route_inside_a_local_network");
    let local = "198.18.0.0/16".parse().unwrap();
    suite::check_route_inside_a_local_network(&routes, tunnel, wide, local);
    ran("route inside a local network");
}

// The contract leaves IPv6 alone: the tunnel gets no IPv6 address, also
// after it is configured again.
#[test]
fn the_tunnel_has_no_ipv6_address_after_each_configure() {
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let tunnel = "ubc-vpn-ipv6-0";
    let dir = state_dir("ipv6");
    let _adapter = wintun.adapter(tunnel);
    let _cleanup = Cleanup(vec![dir.clone()]);
    let routes = WinRoutes::unchecked(&dir);
    let luid = luid(tunnel).unwrap();
    let ipv6 = || {
        let rows = super::routes::addresses_of(windows_sys::Win32::Networking::WinSock::AF_INET6);
        rows.unwrap()
            .iter()
            .filter(|row| value(&row.InterfaceLuid) == luid)
            .count()
    };
    for (n, mtu) in [(2, 1300), (3, 1400), (3, 1400)] {
        routes
            .configure_tunnel(tunnel, Ipv4Addr::new(198, 18, 0, n), mtu)
            .unwrap();
        // Windows adds a link-local address as an interface comes up, a
        // moment later; give it that moment.
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert_eq!(ipv6(), 0, "an IPv6 address after configuring with .{n}");
    }
    ran("ipv6");
}

// A crash between writing a row and adding its route leaves a row with no
// route. The next start drops it without harm.
#[test]
fn a_row_whose_route_was_never_added_is_dropped_at_the_next_start() {
    let _turn = turn();
    let Some(_wintun) = wintun() else { return };
    let dir = state_dir("orphan-row");
    let _cleanup = Cleanup(vec![dir.clone()]);
    let routes = WinRoutes::unchecked(&dir);
    let physical = routes
        .capture_physical(Ipv4Addr::new(192, 0, 2, 1))
        .unwrap();
    let row = crate::journal::Row {
        dest: "192.0.2.1/32".parse().unwrap(),
        luid: luid(physical.interface()).unwrap(),
        next_hop: physical.next_hop().unwrap_or(Ipv4Addr::UNSPECIFIED).into(),
        interface: physical.interface().to_string(),
    };
    let mut journal = crate::journal::Journal::new(crate::journal::Store::Unchecked(dir.clone()));
    journal.write(super::routes::boot(), &[row]).unwrap();
    WinRoutes::unchecked(&dir)
        .remove_all()
        .expect("remove all at the next start");
    assert_eq!(journal.rows(super::routes::boot()), Ok(vec![]));
    ran("orphan row");
}

// Security rule: only a tunnel device is configured or routed through as
// one, never the physical network.
#[test]
fn refuses_to_treat_the_physical_interface_as_the_tunnel() {
    let _turn = turn();
    let Some(_wintun) = wintun() else { return };
    let dir = state_dir("physical");
    let _cleanup = Cleanup(vec![dir.clone()]);
    let routes = WinRoutes::unchecked(&dir);
    let physical = routes
        .capture_physical(Ipv4Addr::new(192, 0, 2, 1))
        .unwrap();
    let wire = physical.interface();
    let configured = routes.configure_tunnel(wire, Ipv4Addr::new(198, 51, 100, 7), 1300);
    assert!(
        matches!(configured, Err(Error::Failed(_))),
        "{configured:?}"
    );
    let routed = routes.add_tunnel_routes(wire, &["198.51.100.0/24".parse().unwrap()]);
    assert!(matches!(routed, Err(Error::Failed(_))), "{routed:?}");
    ran("physical");
}

const CHILD: &str = "UBC_VPN_CRASH_CHILD";

/// The part of `a_killed_service_leaves_what_start_up_removes` that is
/// killed. It does nothing unless that test started it.
#[test]
fn crash_child() {
    let Some(dir) = std::env::var_os(CHILD) else {
        return;
    };
    // Ends this process too if it is stuck, so it never outlives the test.
    watchdog();
    let wintun = Wintun::load().expect("the library");
    let tunnel = "ubc-vpn-crash0";
    let adapter = wintun.adapter(tunnel);
    let routes = WinRoutes::unchecked(&PathBuf::from(dir));
    let gateway = Ipv4Addr::new(192, 0, 2, 1);
    step("child: capture_physical");
    let physical = routes.capture_physical(gateway).unwrap();
    step("child: configure_tunnel");
    routes
        .configure_tunnel(tunnel, Ipv4Addr::new(198, 18, 0, 2), 1300)
        .unwrap();
    step("child: add_gateway_route");
    routes.add_gateway_route(gateway, &physical).unwrap();
    step("child: add_tunnel_routes");
    routes
        .add_tunnel_routes(tunnel, &["198.18.0.0/24".parse().unwrap()])
        .unwrap();
    step("child: ready");
    // A file, not a line on standard output: the test harness's output is
    // not a reliable channel between two processes.
    let dir = PathBuf::from(std::env::var_os(CHILD).unwrap());
    // Written whole, then moved into place, so it is never read half done.
    std::fs::write(dir.join("ready.new"), physical.interface()).unwrap();
    std::fs::rename(dir.join("ready.new"), dir.join("ready")).unwrap();
    std::mem::forget(adapter);
    loop {
        std::thread::park();
    }
}

/// Removes the network device named `name` with the system's own tools.
fn remove_device(name: &str) {
    let script = format!(
        "$id = (Get-NetAdapter -Name '{name}' -IncludeHidden).PnPDeviceID; pnputil /remove-device $id"
    );
    let done = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("powershell");
    println!(
        "REMOVED {name}: {}",
        String::from_utf8_lossy(&done.stdout).trim()
    );
}

/// Whether the adapter `name` is on the network, as `Get-NetAdapter` shows
/// it without `-IncludeHidden`: a device whose process has gone is not.
fn present(name: &str) -> bool {
    let script = format!("@(Get-NetAdapter -Name '{name}' -ErrorAction SilentlyContinue).Count");
    let done = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("powershell");
    let count = String::from_utf8_lossy(&done.stdout).trim().to_string();
    assert!(done.status.success(), "Get-NetAdapter: {count}");
    count != "0"
}

/// How many routes, of either family, go through the interface `luid`.
fn routes_on(luid: u64) -> usize {
    let all = [AF_INET, AF_INET6].map(|family| routes_of(family).expect("the routes"));
    let all = all.iter().flatten();
    all.filter(|row| value(&row.InterfaceLuid) == luid).count()
}

/// Whether the system's table has a route to `dest` through `interface`.
fn has_route(dest: &str, interface: &str) -> bool {
    let routes = WinRoutes::unchecked(&state_dir("look"));
    let addr: Ipv4Net = dest.parse().unwrap();
    routes.uses_interface(addr.addr(), interface) == Verified::Yes
}

// What a service killed mid-connection leaves behind, and that the next
// start removes the product's routes and nothing else.
#[test]
fn a_killed_service_leaves_what_start_up_removes() {
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let dir = state_dir("crash");
    let _cleanup = Cleanup(vec![dir.clone()]);
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "os::routes_tests::crash_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, &dir)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    step("waiting for the child");
    *CHILD_PROCESS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(child);
    let started = std::time::Instant::now();
    let wire = loop {
        if let Ok(wire) = std::fs::read_to_string(dir.join("ready")) {
            break wire;
        }
        assert!(
            started.elapsed() < DEADLINE / 2,
            "the child did not get ready in time"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let tunnel = "ubc-vpn-crash0";
    let tunnel_luid = luid(tunnel).expect("the child's adapter");
    assert!(present(tunnel), "the child's adapter is not on the network");
    assert_ne!(routes_on(tunnel_luid), 0, "the child's routes");
    step("killing the child");
    let child = CHILD_PROCESS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let mut child = child.expect("the child");
    child.kill().unwrap();
    child.wait().unwrap();

    // Wintun's adapter is a software device that lasts while its handle is
    // open (`SwDeviceCreate`), and Windows closes a killed process's handles.
    // So the adapter leaves the network with the process, and every route
    // through it goes too; only its device entry stays, for Wintun to sweep
    // (below). Measured here, since the clean-up after a crash relies on it.
    step("the killed process's adapter and its routes");
    let gone = || !present(tunnel) && routes_on(tunnel_luid) == 0;
    let started = std::time::Instant::now();
    while !gone() && started.elapsed() < std::time::Duration::from_secs(15) {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    println!(
        "AFTER THE KILL, {:?}: adapter present={} routes through it={}",
        started.elapsed(),
        present(tunnel),
        routes_on(tunnel_luid)
    );
    assert!(!present(tunnel), "the killed process's adapter stayed");
    assert_eq!(routes_on(tunnel_luid), 0, "routes through it stayed");
    let adapter = luid(tunnel).is_ok();
    let gateway_route = has_route("192.0.2.1/32", &wire);
    let tunnel_route = adapter && has_route("198.18.0.0/24", tunnel);
    let journal = std::fs::read_to_string(dir.join("routes.journal")).unwrap_or_default();
    println!(
        "SURVIVED adapter={adapter} gateway_route={gateway_route} tunnel_route={tunnel_route}"
    );
    println!("JOURNAL\n{journal}");
    assert!(
        journal.contains("192.0.2.1/32"),
        "the journal lost the gateway route"
    );

    WinRoutes::unchecked(&dir)
        .remove_all()
        .expect("remove all at the next start");
    let left = std::fs::read_to_string(dir.join("routes.journal")).unwrap();
    assert_eq!(left.lines().count(), 1, "rows left: {left}");
    // The gateway's address now follows the default route again, whatever
    // that is: the host route of ours is gone.
    let routes = WinRoutes::unchecked(&state_dir("after"));
    let physical = routes
        .capture_physical(Ipv4Addr::new(192, 0, 2, 1))
        .unwrap();
    let still = Outsider::row(&wire, "192.0.2.1/32".parse().unwrap());
    // SAFETY: the row is valid; deleting it shows whether it was there.
    let deleted = checked(unsafe { DeleteIpForwardEntry2(&still) });
    assert_eq!(
        deleted,
        Err(Error::NotFound),
        "the gateway route survived start-up"
    );
    let _ = physical;

    // An adapter whose process died is an orphan, which Wintun removes when
    // the next adapter is created. Show that, so none is left on the runner.
    // It does so in the background, so give it a moment; if it has not by
    // then, remove the device the way an administrator would, so the runner
    // is left clean either way.
    step("removing the orphaned adapter");
    drop(wintun.adapter("ubc-vpn-sweep0"));
    let gone = || luid(tunnel).is_err();
    let started = std::time::Instant::now();
    while !gone() && started.elapsed() < std::time::Duration::from_secs(15) {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    println!(
        "ADAPTER after the next create: {}",
        if gone() { "removed" } else { "still there" }
    );
    if !gone() {
        remove_device(tunnel);
    }
    assert!(gone(), "the killed process's adapter is still there");
    ran("crash");
}

/// Gives the adapter `name` the interface metric `metric` for `family`,
/// chosen by hand rather than by Windows, as an administrator would.
fn set_interface_metric(name: &str, family: u16, metric: u32) {
    // SAFETY: plain data for which all zeroes is valid; then initialised.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: the pointer is to a valid row.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid.Value = luid(name).expect("the interface");
    // SAFETY: the row names the interface and is valid for the call.
    checked(unsafe { GetIpInterfaceEntry(&mut row) }).expect("read the interface");
    row.UseAutomaticMetric = false;
    row.Metric = metric;
    if family == AF_INET {
        // Documented: must be zero when setting an IPv4 interface.
        row.SitePrefixLength = 0;
    }
    // SAFETY: the row was read back for this interface and is valid.
    checked(unsafe { SetIpInterfaceEntry(&mut row) }).expect("set the metric");
}

// Between equal routes on two interfaces, the one whose interface metric
// Windows has in effect for that family is lower wins; swapped, the other
// wins. The routes' own metrics are the same, so only the interface metric
// tells them apart. Each IPv6 metric is the reverse of its IPv4 one, so an
// IPv6 answer that used the IPv4 metrics, or no metric, is caught.
#[test]
fn the_interface_metric_decides_between_equal_routes() {
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let (first, second) = ("ubc-vpn-metric0", "ubc-vpn-metric1");
    let dir = state_dir("metric");
    let _first = wintun.adapter(first);
    let _second = wintun.adapter(second);
    let _cleanup = Cleanup(vec![dir.clone()]);
    let routes = WinRoutes::unchecked(&dir);
    for (adapter, n) in [(first, 6), (second, 7)] {
        routes
            .configure_tunnel(adapter, Ipv4Addr::new(198, 18, 0, n), 1400)
            .unwrap();
    }
    let net: Ipv4Net = "203.0.113.0/24".parse().unwrap();
    let dest = Ipv4Addr::new(203, 0, 113, 9);
    let net_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0x5, 0, 0, 0, 0, 0);
    let dest_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0x5, 0, 0, 0, 0, 9);
    let rows_v6 = [first, second].map(|adapter| foreign_v6(adapter, net_v6, 48));

    step("equal routes on two adapters");
    Outsider.add_route(first, net);
    Outsider.add_route(second, net);
    for row in &rows_v6 {
        // SAFETY: the row is valid and initialised.
        checked(unsafe { CreateIpForwardEntry2(row) }).expect("an IPv6 route");
    }
    let mut seen = Vec::new();
    let mut best = Vec::new();
    for (low, high) in [(first, second), (second, first)] {
        set_interface_metric(low, AF_INET, 10);
        set_interface_metric(high, AF_INET, 50);
        set_interface_metric(low, AF_INET6, 50);
        set_interface_metric(high, AF_INET6, 10);
        seen.push((
            low,
            [
                routes.uses_interface(dest, low),
                routes.uses_interface(dest, high),
                routes.uses_interface_v6(dest_v6, high),
                routes.uses_interface_v6(dest_v6, low),
            ],
        ));
        // Windows' own choice, which both adapters' IPv4 addresses allow it
        // to make: the rule is Windows', not only ours.
        let chosen = best_route(dest).map(|route| value(&route.InterfaceLuid));
        best.push((low, chosen, luid(low)));
    }
    Outsider.remove_route(first, net);
    Outsider.remove_route(second, net);
    for row in &rows_v6 {
        // SAFETY: as above.
        let _ = unsafe { DeleteIpForwardEntry2(row) };
    }
    step("the routes are gone");

    println!("METRIC {seen:?}");
    println!("METRIC BEST {best:?}");
    for (low, verified) in seen {
        let expected = [Verified::Yes, Verified::No, Verified::Yes, Verified::No];
        assert_eq!(verified, expected, "{low} has the lower IPv4 metric");
    }
    for (low, chosen, expected) in best {
        let expected = expected.expect("the adapter");
        assert_eq!(chosen, Ok(expected), "Windows' choice, {low} lower");
    }
    ran("interface metric");
}

// Security rule: a route on an interface that is down carries nothing, so
// it is never the way to its destination, for either family. Otherwise
// full mode's halves left on a tunnel that is down would read `Yes` while
// Windows sends the traffic out by the local network. The routes count
// while the adapter is up, and are still in the table once it is down.
#[test]
fn a_route_on_a_down_interface_never_counts() {
    let _turn = turn();
    let Some(wintun) = wintun() else { return };
    let tunnel = "ubc-vpn-down0";
    let dir = state_dir("down");
    let mut adapter = wintun.adapter(tunnel);
    let _cleanup = Cleanup(vec![dir.clone()]);
    let routes = WinRoutes::unchecked(&dir);
    routes
        .configure_tunnel(tunnel, Ipv4Addr::new(198, 18, 0, 8), 1400)
        .unwrap();
    let luid = luid(tunnel).unwrap();
    let net: Ipv4Net = "198.51.100.0/24".parse().unwrap();
    let dest = Ipv4Addr::new(198, 51, 100, 9);
    let net_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0x6, 0, 0, 0, 0, 0);
    let dest_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0x6, 0, 0, 0, 0, 9);
    let row_v6 = foreign_v6(tunnel, net_v6, 48);
    let add_v6 = || {
        // SAFETY: the row is valid and initialised.
        checked(unsafe { CreateIpForwardEntry2(&row_v6) })
    };
    let wanted = [Prefix::V4(net), "2001:db8:6::/48".parse().unwrap()];
    // Which of the two routes are in the system's table on the adapter.
    let kept = || {
        let mut rows = routes_of(AF_INET).expect("the IPv4 table");
        rows.extend(routes_of(AF_INET6).expect("the IPv6 table"));
        let ours: Vec<_> = rows
            .iter()
            .filter(|row| value(&row.InterfaceLuid) == luid)
            .filter_map(prefix_of)
            .collect();
        wanted.map(|prefix| ours.contains(&prefix))
    };
    let answers = || {
        [
            routes.uses_interface(dest, tunnel),
            routes.uses_interface_v6(dest_v6, tunnel),
        ]
    };
    let is_up = || up_interfaces().expect("the interfaces").contains(&luid);

    step("routes on the adapter while it is up");
    Outsider.add_route(tunnel, net);
    add_v6().expect("an IPv6 route");
    let while_up = (is_up(), kept(), answers());

    step("ending the adapter's session");
    adapter.end_session();
    let started = std::time::Instant::now();
    while is_up() && started.elapsed() < std::time::Duration::from_secs(15) {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let up_after = is_up();
    // Should Windows drop the routes as the adapter goes down, they are
    // added again, on the adapter that is down.
    let kept_by_windows = kept();
    if !kept_by_windows[0] {
        Outsider.add_route(tunnel, net);
    }
    if !kept_by_windows[1] {
        add_v6().expect("an IPv6 route on the adapter that is down");
    }
    let while_down = (kept(), answers());

    Outsider.remove_route(tunnel, net);
    // SAFETY: as above.
    let _ = unsafe { DeleteIpForwardEntry2(&row_v6) };
    step("the routes are gone");

    println!("DOWN up: {while_up:?}");
    println!("DOWN kept by Windows: {kept_by_windows:?}, still up: {up_after}");
    println!("DOWN down: {while_down:?}");
    let (up, kept_up, answers_up) = while_up;
    assert!(up, "the adapter was not up with its session running");
    assert_eq!(kept_up, [true, true], "the routes were not added");
    assert_eq!(
        answers_up,
        [Verified::Yes, Verified::Yes],
        "the routes did not count while the adapter was up"
    );
    assert!(!up_after, "the adapter is still up after its session ended");
    let (kept_down, answers_down) = while_down;
    assert_eq!(kept_down, [true, true], "the routes are not on the adapter");
    assert_eq!(
        answers_down,
        [Verified::No, Verified::No],
        "a route on the adapter that is down counted"
    );
    ran("down interface");
}
