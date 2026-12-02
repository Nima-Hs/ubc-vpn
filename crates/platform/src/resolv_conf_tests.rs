use std::net::Ipv4Addr;

use super::*;
use crate::network::known_servers;

fn ips(list: &[&str]) -> Vec<IpAddr> {
    list.iter().map(|text| text.parse().unwrap()).collect()
}

#[test]
fn every_server_is_listed_and_nothing_else() {
    let text = "# nameserver 192.0.2.1\n\
        search lan.example\n\
        nameserver 10.8.8.8\n\
        \tnameserver\t192.0.2.53 # the second\r\n\
        nameserver fe80::1%en0\n\
        nameserver ::1\n\
        nameserver\n\
        nameservers 192.0.2.2\n";
    let expected = ips(&["10.8.8.8", "192.0.2.53", "fe80::1", "::1"]);
    assert_eq!(listed(text).collect::<Vec<_>>(), expected);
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
    let read = servers(&[&one, &none, &two]);
    let unreadable = servers(&[&one, dir.to_str().unwrap()]);
    let _ = std::fs::remove_dir_all(&dir);
    let expected = ips(&["10.8.8.8", "192.0.2.53", "10.8.8.8", "10.8.4.4"]);
    assert_eq!(read, Ok(expected));
    assert!(unreadable.is_err(), "{unreadable:?}");
}

// Security rule: a list that cannot be read, or that names a resolver on this
// machine with none listed behind it, over IPv4 or IPv6, does not say where
// names go. It is never taken for "no servers".
#[test]
fn a_list_that_does_not_say_where_names_go_is_not_known() {
    let known = |system: &[&str], behind: &[&str]| {
        let found = known_servers(Ok(ips(system)), Ok(ips(behind)))?;
        Some(found.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>())
    };
    let some = |list: &[&str]| Some(list.iter().map(ToString::to_string).collect::<Vec<_>>());
    for stub in ["127.0.0.53", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::"] {
        assert_eq!(known(&[stub], &[]), None, "{stub}");
        assert_eq!(known(&[stub], &["127.0.0.1", "::1"]), None, "{stub}");
        // A server beside it does not say what the stub asks.
        assert_eq!(known(&[stub, "10.8.8.8"], &[]), None, "{stub}");
        let lan = ["10.8.8.8", "10.8.4.4", "10.8.8.8"];
        assert_eq!(known(&[stub], &lan), some(&["10.8.4.4", "10.8.8.8"]));
        // The stub asks an IPv6 server: known, and none of it IPv4.
        assert_eq!(known(&[stub], &["2001:db8::53"]), some(&[]), "{stub}");
    }
    assert_eq!(known(&[], &[]), None, "nothing listed means this machine");
    assert_eq!(known(&["2001:db8::53"], &[]), some(&[]));
    assert_eq!(
        known(&["10.8.8.8"], &["192.0.2.53"]),
        some(&["10.8.8.8", "192.0.2.53"])
    );
    let unread = || Err(Error::Unsupported);
    assert_eq!(known_servers(unread(), Ok(ips(&["10.8.8.8"]))), None);
    assert_eq!(known_servers(Ok(ips(&["10.8.8.8"])), unread()), None);
}
