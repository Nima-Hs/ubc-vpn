//! The stand-in gateway itself: each scenario comes up, answers a plain
//! client the way its description says, and logs what it received.
//!
//! These say nothing yet about how `libopenconnect` reads the replies. That
//! is settled when the login engine drives the gateway, and the replies may
//! change then.
//!
//! All names, passwords and cookies here are made up.

#[path = "gateway/mod.rs"]
mod gateway;

use gateway::{Gateway, post, post_as};
use serde_json::Value;

const ANSWERS: &str = "username=someone&password=not-a-real-password";

/// Starts `scenario`, asks for the form and answers it, and returns the two
/// replies and the gateway. `None` when the test is skipped.
fn login(scenario: &str) -> Option<(Value, Value, Gateway)> {
    let gateway = Gateway::start(scenario)?;
    let reply = |path, body| -> Value {
        let line = post(gateway.port, path, body);
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("{scenario} {path}: {e}: {line}"))
    };
    let (first, second) = (reply("/", ""), reply("/auth", ANSWERS));
    ubc_vpn_test_lines::whole_line!("RAN: gateway {scenario}");
    Some((first, second, gateway))
}

fn text<'a>(reply: &'a Value, field: &str) -> &'a str {
    reply[field].as_str().unwrap_or_default()
}

/// The form asks for a username and a password, by those names.
fn is_login_form(reply: &Value) -> bool {
    let body = text(reply, "body");
    reply["status"] == 200
        && body.contains(r#"<input type="text" name="username""#)
        && body.contains(r#"<input type="password" name="password""#)
}

fn gives_cookie(reply: &Value) -> bool {
    text(reply, "cookie").starts_with("webvpn=FAKE-GATEWAY-COOKIE-")
        && text(reply, "body").contains(r#"type="complete""#)
}

#[test]
fn accept_shows_the_form_and_gives_a_cookie_and_logs_both_requests() {
    let Some((first, second, gateway)) = login("accept") else {
        return;
    };
    assert!(
        is_login_form(&first) && gives_cookie(&second),
        "{first} {second}"
    );
    let requests = gateway.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(requests[0].contains(r#""listener": "main", "method": "POST", "path": "/", "#));
    let answered =
        format!(r#""listener": "main", "method": "POST", "path": "/auth", "body": "{ANSWERS}""#);
    assert!(requests[1].contains(&answered), "{requests:?}");
}

// As UBC's gateway since December 2026: a login request whose user agent
// does not start with "AnyConnect" gets 404 and no form, in every scenario.
#[test]
fn a_user_agent_not_starting_with_anyconnect_gets_404() {
    let Some(gateway) = Gateway::start("accept") else {
        return;
    };
    for agent in ["UBC VPN", "Open AnyConnect VPN Agent v9.21", ""] {
        let reply: Value = serde_json::from_str(&post_as(gateway.port, "/", "", agent)).unwrap();
        assert_eq!(reply["status"], 404, "{agent}: {reply}");
        assert!(
            !is_login_form(&reply) && reply["cookie"].is_null(),
            "{reply}"
        );
    }
    let reply: Value =
        serde_json::from_str(&post_as(gateway.port, "/auth", ANSWERS, "UBC VPN")).unwrap();
    assert!(
        reply["status"] == 404 && reply["cookie"].is_null(),
        "{reply}"
    );
    for agent in ["AnyConnect", "AnyConnect UBC VPN 0.0.0"] {
        let reply: Value = serde_json::from_str(&post_as(gateway.port, "/", "", agent)).unwrap();
        assert!(is_login_form(&reply), "{agent}: {reply}");
    }
    let requests = gateway.requests();
    assert!(
        requests[0].contains(r#""agent": "UBC VPN""#),
        "{requests:?}"
    );
}

#[test]
fn reject_shows_the_form_again_with_an_error() {
    let Some((first, second, _gateway)) = login("reject") else {
        return;
    };
    assert!(is_login_form(&first) && is_login_form(&second), "{second}");
    assert!(text(&second, "body").contains("<error>Login failed.</error>"));
    assert!(second["cookie"].is_null(), "{second}");
}

#[test]
fn code_asks_for_a_one_time_code_before_it_gives_a_cookie() {
    let Some((_, second, gateway)) = login("code") else {
        return;
    };
    let body = text(&second, "body");
    assert!(
        body.contains(r#"<input type="password" name="secondary_password""#),
        "{body}"
    );
    assert!(second["cookie"].is_null() && !body.contains(r#"name="username""#));
    let third: Value =
        serde_json::from_str(&post(gateway.port, "/code", "secondary_password=000000")).unwrap();
    assert!(gives_cookie(&third), "{third}");
}

#[test]
fn group_shows_a_choice_and_hang_never_answers_the_login() {
    let Some((first, _, _gateway)) = login("group") else {
        return;
    };
    assert!(text(&first, "body").contains(r#"<select name="group_list""#));
    let (first, second, _gateway) = login("hang").expect("the first scenario ran");
    assert!(is_login_form(&first), "{first}");
    assert_eq!(second["error"], "TimeoutError", "{second}");
}

// The three scenarios that try to send the client elsewhere all point at the
// second listener, and that listener logs whoever follows.
#[test]
fn redirect_action_and_csd_point_at_the_other_listener() {
    let Some((first, _, gateway)) = login("redirect") else {
        return;
    };
    let elsewhere = format!("https://127.0.0.1:{}", gateway.other_port);
    assert_eq!(
        (&first["status"], text(&first, "location")),
        (&302.into(), format!("{elsewhere}/").as_str())
    );
    assert!(
        gateway
            .requests()
            .iter()
            .all(|line| line.contains(r#""listener": "main""#))
    );
    let followed: Value = serde_json::from_str(&post(gateway.other_port, "/", "")).unwrap();
    assert!(gives_cookie(&followed), "{followed}");
    let last = gateway.requests().pop().unwrap_or_default();
    assert!(last.contains(r#""listener": "other""#), "{last}");

    let (first, _, gateway) = login("action").expect("the first scenario ran");
    let action = format!(r#"action="https://127.0.0.1:{}/auth""#, gateway.other_port);
    assert!(
        is_login_form(&first) && text(&first, "body").contains(&action),
        "{first}"
    );

    let (first, _, gateway) = login("csd").expect("the first scenario ran");
    let base = format!(
        "<host-scan-base-uri>https://127.0.0.1:{}/",
        gateway.other_port
    );
    assert!(
        is_login_form(&first) && text(&first, "body").contains(&base),
        "{first}"
    );
}

// A client that connects and then says nothing, as one does that stops at
// the certificate, must not keep the gateway from serving the next one.
#[test]
fn a_client_that_stalls_in_the_handshake_does_not_block_the_gateway() {
    let Some(gateway) = Gateway::start("accept") else {
        return;
    };
    let stalled = std::net::TcpStream::connect(("127.0.0.1", gateway.port)).unwrap();
    let line = post(gateway.port, "/", "");
    let reply: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line}"));
    assert!(is_login_form(&reply), "{reply}");
    drop(stalled);
}

// The gateway does not outlive the test that started it, however that test
// ends: it watches its standard input, which closes with the test process.
#[test]
fn the_gateway_stops_when_its_parent_is_gone() {
    let Some(gateway) = Gateway::start("accept") else {
        return;
    };
    assert!(gateway.stops_without_its_parent());
}

#[test]
fn fields_shows_a_hidden_field_one_for_a_second_login_and_a_group() {
    let Some((first, _, _gateway)) = login("fields") else {
        return;
    };
    let body = text(&first, "body");
    assert!(is_login_form(&first), "{first}");
    assert!(body.contains(r#"name="secondary_password" label="Second:" second-auth="1""#));
    assert!(body.contains(r#"<input type="hidden" name="token""#));
    assert!(body.contains(r#"<select name="group_list""#));
}

// "sms" reads the method from the username, as UBC's gateway does: `@sms`
// is refused with the form again, saying the codes were texted, and a
// texted code after the `@` is taken.
#[test]
fn sms_refuses_the_text_request_and_takes_a_texted_code() {
    let Some(gateway) = Gateway::start("sms") else {
        return;
    };
    let reply =
        |body: &str| -> Value { serde_json::from_str(&post(gateway.port, "/auth", body)).unwrap() };
    let texted = reply("username=someone%40sms&password=not-a-real-password");
    assert!(is_login_form(&texted), "{texted}");
    assert!(text(&texted, "body").contains("<error>New SMS passcodes sent.</error>"));
    assert!(texted["cookie"].is_null(), "{texted}");
    let taken = reply("username=someone%400000000&password=not-a-real-password");
    assert!(gives_cookie(&taken), "{taken}");
    let wrong = reply("username=someone%40app&password=not-a-real-password");
    assert!(
        text(&wrong, "body").contains("<error>Login failed.</error>"),
        "{wrong}"
    );
    // As libopenconnect answers: in XML.
    let xml = |name: &str| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-reply"><auth><username>{name}</username><password>not-a-real-password</password></auth></config-auth>"#
        )
    };
    let texted = reply(&xml("someone@sms"));
    assert!(
        text(&texted, "body").contains("New SMS passcodes sent."),
        "{texted}"
    );
    assert!(gives_cookie(&reply(&xml("someone@12345678"))));
    ubc_vpn_test_lines::whole_line!("RAN: gateway sms");
}
