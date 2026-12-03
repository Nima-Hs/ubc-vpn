use std::net::Ipv4Addr;

use super::*;
use crate::network::known_servers;

/// Addresses, each with its interface's number after a `%`.
fn ips(list: &[&str]) -> Vec<Zoned> {
    let zoned = list
        .iter()
        .map(|text| text.split_once('%').unwrap_or((*text, "0")));
    zoned
        .map(|(addr, zone)| (addr.parse().unwrap(), zone.parse().unwrap()))
        .collect()
}

/// The interfaces of a made-up machine.
fn index(name: &str) -> Option<u32> {
    match name {
        "lo0" => Some(1),
        "en0" => Some(4),
        _ => None,
    }
}

#[test]
fn every_server_is_listed_and_nothing_else() {
    let text = "# nameserver 192.0.2.1\n\
        search lan.example\n\
        nameserver 10.8.8.8\n\
        \tnameserver\t192.0.2.53 # the second\r\n\
        nameserver fe80::1%en0\n\
        nameserver fe80::2%7\n\
        nameserver fe80::3%gone9\n\
        nameserver fe80::4\n\
        nameserver ::1\n\
        nameservers 192.0.2.2\n";
    let expected = ips(&[
        "10.8.8.8",
        "192.0.2.53",
        "fe80::1%4",
        "fe80::2%7",
        "fe80::3",
        "fe80::4",
        "::1",
    ]);
    assert_eq!(listed(text, &index), Some(expected));
}

// Security rule: a server that cannot be read is one that is not known, so
// the rest is not the whole list.
#[test]
fn a_list_with_a_server_that_cannot_be_read_is_not_understood() {
    for unclear in [
        "",
        "10.8.2056",
        "10.8.8.8.",
        "dns.lan.example",
        "0x0a080808",
    ] {
        let text = format!("nameserver 192.0.2.53\nnameserver {unclear}\n");
        assert_eq!(listed(&text, &index), None, "{unclear:?}");
    }
}

// A file that is not there lists nothing. One that cannot be read (a folder
// here) is an error: "could not tell" is not "no servers".
#[test]
fn the_files_are_joined_and_an_unreadable_one_is_an_error() {
    let dir = std::env::temp_dir().join(format!("ubc-vpn-resolv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let (one, two, none) = (path("one"), path("two"), path("none"));
    std::fs::write(&one, "nameserver 10.8.8.8\nnameserver 192.0.2.53\n").unwrap();
    std::fs::write(&two, "nameserver 10.8.8.8\nnameserver 10.8.4.4\n").unwrap();
    let read = servers(&[&one, &none, &two], &index);
    let unreadable = servers(&[&one, dir.to_str().unwrap()], &index);
    // One cut off where reading stops, though what was read is clear, and
    // one that just fits.
    let padded = |len: u64| {
        let mut text = "nameserver 192.0.2.53\n#".to_string();
        text.extend(std::iter::repeat_n('x', len as usize - text.len()));
        std::fs::write(&two, text).unwrap();
        servers(&[&two], &index)
    };
    let (fits, cut) = (padded(MOST), padded(MOST + 1));
    let _ = std::fs::remove_dir_all(&dir);
    let expected = ips(&["10.8.8.8", "192.0.2.53", "10.8.8.8", "10.8.4.4"]);
    assert_eq!(read, Ok(expected));
    assert!(unreadable.is_err(), "{unreadable:?}");
    assert_eq!(fits, Ok(ips(&["192.0.2.53"])));
    assert!(cut.is_err(), "{cut:?}");
}

// Security rule: names that go to a resolver on this machine go where that
// resolver asks, which is not known, whatever else is listed: at a loopback
// address, or at one of the machine's own, over IPv4 or IPv6. Only
// systemd-resolved's own addresses are explained, by its own list. A list
// that could not be read is never taken for "no servers".
#[test]
fn a_list_that_does_not_say_where_names_go_is_not_known() {
    let own = ["192.168.0.10", "2001:db8::10", "127.0.0.1", "::1"];
    let known = |system: &[&str], resolved: &[&str]| {
        let found = known_servers(Ok(ips(system)), Ok(ips(resolved)), Ok(ips(&own)))?;
        Some(found.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>())
    };
    let some = |list: &[&str]| Some(list.iter().map(ToString::to_string).collect::<Vec<_>>());
    let lan = ["10.8.8.8", "10.8.4.4", "10.8.8.8"];
    for stub in ["127.0.0.53", "127.0.0.54"] {
        assert_eq!(known(&[stub], &lan), some(&["10.8.4.4", "10.8.8.8"]));
        assert_eq!(known(&[stub], &[]), None, "{stub}");
        assert_eq!(known(&[stub, "10.8.1.1"], &[]), None, "{stub}");
        assert_eq!(known(&[stub], &["10.8.8.8", "127.0.0.1"]), None, "{stub}");
        assert_eq!(known(&[stub], &["192.168.0.10"]), None, "{stub}");
        // The stub asks an IPv6 server: known, and none of it IPv4.
        assert_eq!(known(&[stub], &["2001:db8::53"]), some(&[]), "{stub}");
        assert_eq!(known(&[stub, "::1"], &lan), None, "{stub}");
    }
    // Some other resolver, which systemd-resolved's list says nothing of.
    for other in [
        "127.0.0.1",
        "127.0.0.2",
        "127.0.1.1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:127.0.0.53",
        "0.0.0.0",
        "::",
        "192.168.0.10",
        "::ffff:192.168.0.10",
        "2001:db8::10",
    ] {
        assert_eq!(known(&[other], &lan), None, "{other}");
        assert_eq!(known(&[other, "10.8.8.8"], &lan), None, "{other}");
    }
    // A link-local address is this machine's only on its own link: lo0's
    // `fe80::1` (1) is not a router's on another (4). With no interface for
    // either, it may be.
    let own = Ok(ips(&["fe80::1%1", "fe80::9%4", "fe80::8"]));
    let zoned =
        |server: &str| known_servers(Ok(ips(&[server, "10.8.8.8"])), Ok(vec![]), own.clone());
    let router = Some(vec![Ipv4Addr::new(10, 8, 8, 8)]);
    assert_eq!(zoned("fe80::1%4"), router);
    assert_eq!(zoned("fe80::9%1"), router);
    for mine in [
        "fe80::1%1",
        "fe80::9%4",
        "fe80::1",
        "fe80::9",
        "fe80::8%4",
        "fe80::8",
    ] {
        assert_eq!(zoned(mine), None, "{mine}");
    }
    // Any other address is the machine's whatever the interface.
    let own = Ok(ips(&["2001:db8::10%4"]));
    let global = known_servers(Ok(ips(&["2001:db8::10%1"])), Ok(vec![]), own);
    assert_eq!(global, None);
    assert_eq!(known(&[], &lan), None, "nothing listed means this machine");
    assert_eq!(known(&["2001:db8::53"], &[]), some(&[]));
    assert_eq!(known(&["::ffff:10.8.8.8"], &[]), some(&["10.8.8.8"]));
    // resolved's list is not asked about when nothing asks resolved.
    assert_eq!(known(&["10.8.8.8"], &["192.0.2.53"]), some(&["10.8.8.8"]));
    let unread = || Err(Error::Unsupported);
    let server = || Ok(ips(&["10.8.8.8"]));
    let stub = || Ok(ips(&["127.0.0.53"]));
    assert_eq!(known_servers(unread(), server(), Ok(vec![])), None);
    assert_eq!(known_servers(stub(), unread(), Ok(vec![])), None);
    assert_eq!(known_servers(server(), server(), unread()), None);
    let plain = Some(vec![Ipv4Addr::new(10, 8, 8, 8)]);
    assert_eq!(known_servers(server(), unread(), Ok(vec![])), plain);
}
