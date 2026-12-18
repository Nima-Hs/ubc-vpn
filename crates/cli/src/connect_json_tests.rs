//! `connect --json`, with a stand-in for the app on a thread of its own, on
//! the other end of two pipes.

use std::io::{BufRead, BufReader, Lines, PipeReader, PipeWriter, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ubc_vpn_core::login::{CliMessage, LoginErrorCode, PromptKind};
use ubc_vpn_core::policy::Policy;
use ubc_vpn_core::protocol::{ErrorCode, ErrorInfo, MAX_LINE_BYTES, decode};
use ubc_vpn_core::redact::Secret;
use ubc_vpn_engine::fake::{FakeEngine, Script};
use ubc_vpn_engine::{Cancel, Gateway, LogSink, LoginEngine, LoginError, Prompts, Session};

use crate::client::ClientError;
use crate::connect::{BUSY, CANCELLED, LOGIN_REFUSED, start, stop};
use crate::connect_json::connect;
use crate::test_support::{
    CODE, COOKIE, PASSWORD, ROUTES, Scene, Typist, brief, gateway_script, saved,
};
use crate::{FAILED, NOT_OWNER, NOT_RUNNING};

/// What the command writes, line by line, as the app reads it.
type FromCli = Lines<BufReader<PipeReader>>;

/// Runs `connect --json` in `scene`, logging in through `engine`, with `app`
/// playing the app. `app` is given the command's output and its input, and
/// what it returns is handed back with the exit status and standard error.
///
/// Every `app` here ends by itself, and when it does its end of the input
/// closes, which stops the command: so a test fails where it could hang.
fn drive_through<T: Send + 'static>(
    scene: &Scene,
    engine: &dyn Fn() -> Box<dyn LoginEngine>,
    app: impl FnOnce(FromCli, PipeWriter) -> T + Send + 'static,
) -> (u8, T, String) {
    let (from_cli, mut out) = std::io::pipe().unwrap();
    let (input, to_cli) = std::io::pipe().unwrap();
    let playing = std::thread::spawn(move || app(BufReader::new(from_cli).lines(), to_cli));
    let platform = || Ok(scene.rig.fake.platform(&scene.rig.root));
    let engines = |_: &Policy| Ok(engine());
    let mut err = Vec::new();
    let input = BufReader::new(input);
    let code = connect(
        &platform,
        crate::connect::Which::default(),
        &engines,
        input,
        brief(),
        &mut out,
        &mut err,
    );
    drop(out);
    let played = playing.join().unwrap();
    (code, played, String::from_utf8(err).unwrap())
}

fn drive<T: Send + 'static>(
    scene: &Scene,
    app: impl FnOnce(FromCli, PipeWriter) -> T + Send + 'static,
) -> (u8, T, String) {
    drive_through(scene, &|| Box::new(scene.gateway.clone()), app)
}

fn answer(to_cli: &mut PipeWriter, id: u32, value: &str) {
    writeln!(to_cli, r#"{{"type":"answer","id":{id},"value":"{value}"}}"#).unwrap();
}

/// An app that answers each question with the next of `answers`, cancels
/// when it has none left, and returns every line it was sent.
fn answering(answers: &'static [&'static str]) -> impl FnOnce(FromCli, PipeWriter) -> Vec<String> {
    move |lines, mut to_cli| {
        let mut answers = answers.iter();
        let mut seen = Vec::new();
        for line in lines {
            let line = line.unwrap();
            if let Ok(CliMessage::Prompt { id, .. }) = decode(&line) {
                match answers.next() {
                    Some(value) => answer(&mut to_cli, id, value),
                    None => writeln!(to_cli, r#"{{"type":"cancel"}}"#).unwrap(),
                }
            }
            seen.push(line);
        }
        seen
    }
}

fn error_line(code: &str, message: &str) -> String {
    format!(r#"{{"type":"error","code":"{code}","message":"{message}"}}"#)
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let patience = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < patience, "waited too long for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

const CANCELLED_LINE: &str = "Login was cancelled.";

/// Runs `connect --json` while the login waits on the gateway with every
/// question answered. `act` is the app's next move; it gives its end of the
/// input back to keep it open, or drops it. Returns the exit status and the
/// lines the command wrote after that.
fn while_the_login_waits(
    act: impl FnOnce(PipeWriter) -> Option<PipeWriter> + Send + 'static,
) -> (u8, Vec<String>, Scene) {
    let scene = Scene::usual();
    scene.gateway.hold();
    let gateway = scene.gateway.clone();
    let (code, rest, _) = drive(&scene, move |mut lines, mut to_cli| {
        for (id, value) in [(1, PASSWORD), (2, CODE)] {
            lines.next().unwrap().unwrap();
            answer(&mut to_cli, id, value);
        }
        // Three answers: the saved username, which answered for itself,
        // and these two. Then the login is waiting on the gateway.
        wait_until("the answers to arrive", || gateway.answers().len() == 3);
        let kept_open = act(to_cli);
        // A login that this did not stop would wait for ever. It is let go
        // after a while, and would then succeed and fail the test.
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            gateway.release();
        });
        let rest: Vec<String> = lines.map(Result::unwrap).collect();
        drop(kept_open);
        rest
    });
    (code, rest, scene)
}

#[test]
fn the_app_is_asked_and_told_done_once_the_service_accepts() {
    let mut scene = Scene::usual();
    // The service's own gateway is slow to open the tunnel.
    let slow = FakeEngine::new(gateway_script());
    slow.hold();
    scene.service = None;
    scene.service = Some(scene.rig.service_on(slow.clone()));
    let let_go = slow.clone();
    // Let go in the end whatever happens, so nothing is left waiting. Long
    // after the command should have ended: a command that waited for the
    // outcome instead gives up first, at its own limit, and fails below.
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(8));
        let_go.release();
    });

    let (code, lines, err) = drive(&scene, answering(&[PASSWORD, CODE]));
    assert_eq!((code, err.as_str()), (0, ""));
    assert_eq!(
        lines,
        [
            r#"{"type":"prompt","id":1,"kind":"password","label":"Password"}"#,
            r#"{"type":"prompt","id":2,"kind":"code","label":"Password"}"#,
            r#"{"type":"done"}"#,
        ]
    );
    // "done" means accepted: the command has ended and the service is still
    // connecting. It carries on from there.
    assert!(scene.state().contains(r#""state":"connecting""#));
    slow.release();
    wait_until("the connection", || {
        scene.state().contains(r#""state":"connected""#)
    });
    // Security rule: no answer and no cookie in anything the app is sent.
    let shown = [lines.concat(), scene.state()].concat();
    for secret in [PASSWORD, CODE, COOKIE] {
        assert!(!shown.contains(secret), "{secret} was shown");
    }
}

// Security rule: a cancel stops a login that is waiting on the gateway, not
// only one that is waiting for an answer, and nothing is then connected. So
// does the app going away.
#[test]
fn a_cancel_or_a_closed_input_stops_a_login_that_is_waiting() {
    let cancel = |mut to_cli: PipeWriter| {
        writeln!(to_cli, r#"{{"type":"cancel"}}"#).unwrap();
        Some(to_cli)
    };
    let close = |_| None;
    for (code, last, scene) in [while_the_login_waits(cancel), while_the_login_waits(close)] {
        assert_eq!(code, CANCELLED);
        assert_eq!(last, [error_line("cancelled", CANCELLED_LINE)]);
        assert!(scene.state().contains(r#""state":"disconnected""#));
    }
}

// Answers nobody asked for are not kept without end: an app that sends
// them is given up on.
#[test]
fn answers_to_no_question_are_not_piled_up() {
    let (code, last, _) = while_the_login_waits(|mut to_cli| {
        for _ in 0..20 {
            // The command stops reading part-way through these.
            let _ = writeln!(to_cli, r#"{{"type":"answer","id":3,"value":"made-up"}}"#);
        }
        Some(to_cli)
    });
    assert_eq!(code, CANCELLED);
    assert_eq!(last, [error_line("cancelled", CANCELLED_LINE)]);
}

/// A login that takes no notice of a cancel until it is too late, and may
/// then still ask a question.
struct TooLate {
    asks: bool,
    /// Set once the login is under way.
    begun: Arc<AtomicBool>,
}

impl LoginEngine for TooLate {
    fn login(
        &self,
        _: &Gateway,
        prompts: &mut Prompts<'_>,
        cancel: &Cancel,
        _: &LogSink,
    ) -> Result<Session, LoginError> {
        self.begun.store(true, Ordering::SeqCst);
        wait_until("the cancel", || cancel.is_cancelled());
        if self.asks {
            let script = gateway_script();
            prompts.ask(&script.form[1].0)?;
        }
        Ok(Session {
            cookie: Secret::new(COOKIE),
            gateway_addr: [192, 0, 2, 1].into(),
        })
    }
}

// Security rule: a session that arrives after the user gave up is thrown
// away, not handed to the service. And nothing is asked of a user who gave
// up.
#[test]
fn nothing_is_asked_or_used_after_a_cancel() {
    for asks in [false, true] {
        let scene = Scene::usual();
        let begun = Arc::new(AtomicBool::new(false));
        let engine = || {
            let begun = begun.clone();
            Box::new(TooLate { asks, begun }) as Box<dyn LoginEngine>
        };
        let seen = begun.clone();
        let (code, lines, _) = drive_through(&scene, &engine, move |lines, to_cli| {
            // Not before the login is under way: a cancel before that is
            // another test's.
            wait_until("the login", || seen.load(Ordering::SeqCst));
            drop(to_cli);
            lines.map(Result::unwrap).collect::<Vec<_>>()
        });
        assert_eq!(code, CANCELLED, "asks: {asks}");
        assert_eq!(lines, [error_line("cancelled", CANCELLED_LINE)]);
        assert!(scene.state().contains(r#""state":"disconnected""#));
    }
}

// Each way of failing has the code the app acts on, and the exit status the
// terminal command gives for it. A connect that could not succeed asks the
// app nothing.
#[test]
fn every_failure_has_its_code() {
    let usual = format!(r#"{{"username":"alice",{ROUTES}}}"#);
    let fails = |scene: &Scene, answers, code: &str, status: u8, said: &str| {
        let (exit, lines, _) = drive(scene, answering(answers));
        let last = lines.last().unwrap();
        let start = format!(r#"{{"type":"error","code":"{code}","message":""#);
        assert!(last.starts_with(&start) && last.contains(said), "{last}");
        assert_eq!(exit, status, "{last}");
        lines.len() - 1
    };

    let before_asking: [(Option<&str>, &str, &str, &str); 3] = [
        (None, "", "route_refused", "No UBC networks are chosen yet."),
        (
            Some("not json"),
            "",
            "internal",
            "settings file cannot be read",
        ),
        (Some(&usual), r#","pins":[]"#, "internal", "policy file is"),
    ];
    for (settings, policy_extra, code, said) in before_asking {
        let scene = Scene::new(settings, policy_extra);
        assert_eq!(fails(&scene, &[], code, FAILED, said), 0);
        assert!(!scene.gateway_was_asked());
    }

    let mut scene = Scene::usual();
    scene.service = None;
    let said = "service is installed but not running";
    assert_eq!(
        fails(&scene, &[], "service_unavailable", NOT_RUNNING, said),
        0
    );

    let scene = Scene::usual();
    scene.rig.claim_as_someone_else();
    assert_eq!(
        fails(&scene, &[], "not_owner", NOT_OWNER, "not the owner"),
        0
    );

    let scene = Scene::usual();
    let mut typist = Typist::typing(&[Some(PASSWORD), Some(CODE)]);
    assert_eq!(scene.connect(&mut typist).0, 0);
    assert_eq!(fails(&scene, &[], "busy", BUSY, "disconnect` first"), 0);

    // The gateway's side. Only a wrong answer comes after questions.
    let scene = Scene::usual();
    let wrong: &[&str] = &["wrong-password-0000", CODE, PASSWORD];
    let asked = fails(&scene, wrong, "wrong_password", LOGIN_REFUSED, "rejected");
    assert_eq!(asked, 2, "nothing is asked twice");

    // A username refused before any password: check its form.
    let mut scene = Scene::usual();
    let mut script = gateway_script();
    script.form.truncate(1);
    script.form[0].1 = Secret::new("alice.dept@app");
    scene.gateway = FakeEngine::new(script);
    let said = "CWL.dept";
    assert_eq!(fails(&scene, &[], "check_username", LOGIN_REFUSED, said), 0);

    let scene = Scene::usual();
    scene.gateway.set_reachable(false);
    let said = "could not be reached";
    assert_eq!(fails(&scene, &[], "gateway_unreachable", FAILED, said), 0);

    let mut scene = Scene::usual();
    let other = format!("pin-sha256:{}=", "B".repeat(43));
    scene.gateway = FakeEngine::new(Script::new(other.try_into().unwrap()));
    let said = ubc_vpn_core::protocol::CERTIFICATE_CHANGED;
    assert_eq!(fails(&scene, &[], "pin_mismatch", FAILED, said), 0);
}

// What the service can answer, as the app is told it.
#[test]
fn the_services_answers_have_their_codes() {
    let refused = |code| {
        let message = "made up".to_string();
        ClientError::Refused(ErrorInfo { code, message })
    };
    let cases = [
        (refused(ErrorCode::Busy), LoginErrorCode::Busy),
        (refused(ErrorCode::NotOwner), LoginErrorCode::NotOwner),
        (
            refused(ErrorCode::RouteRefused),
            LoginErrorCode::RouteRefused,
        ),
        (refused(ErrorCode::Internal), LoginErrorCode::Internal),
        (ClientError::NotOwner, LoginErrorCode::NotOwner),
        // Not there, not the same version, not the service, or gone.
        (ClientError::NotRunning, LoginErrorCode::ServiceUnavailable),
        (
            ClientError::Mismatch(None),
            LoginErrorCode::ServiceUnavailable,
        ),
        (
            ClientError::NotTheService,
            LoginErrorCode::ServiceUnavailable,
        ),
        (
            ClientError::Lost("made up".to_string()),
            LoginErrorCode::ServiceUnavailable,
        ),
    ];
    for (error, code) in cases {
        let named = format!("{error:?}");
        assert_eq!(stop(error).code, code, "{named}");
    }
}

// Security rule: an app that does not follow the conversation is given up
// on, the login with it, and what it sent is never repeated back.
#[test]
fn an_app_that_makes_no_sense_ends_the_login() {
    const NONSENSE: &str = "hunter2-made-up-not-json";
    let said = "The app sent something that is not an answer to the question asked.";
    let answer_to =
        |id: u32, value: &str| format!(r#"{{"type":"answer","id":{id},"value":"{value}"}}"#);
    let replies = [
        // The answer to another question.
        answer_to(7, PASSWORD),
        NONSENSE.to_string(),
        r#"{"type":"answer","id":1,"value":"correct-horse-battery","more":1}"#.to_string(),
        // A line one byte longer than a message may be.
        answer_to(1, &"x".repeat(MAX_LINE_BYTES - answer_to(1, "").len())),
    ];
    for reply in replies {
        let scene = Scene::usual();
        let (code, lines, err) = drive(&scene, move |mut lines, mut to_cli| {
            let question = lines.next().unwrap().unwrap();
            // The command may stop reading part-way through a long line.
            let _ = writeln!(to_cli, "{reply}");
            // Its end of the input closes here, so that a command which
            // went on to another question would be stopped.
            drop(to_cli);
            let mut seen = vec![question];
            seen.extend(lines.map(Result::unwrap));
            seen
        });
        assert_eq!(code, FAILED);
        assert_eq!(lines.len(), 2, "one question, then the end: {lines:?}");
        assert_eq!(lines[1], error_line("internal", said));
        assert!(scene.state().contains(r#""state":"disconnected""#));
        assert!(!lines.concat().contains(NONSENSE) && !err.contains(NONSENSE));
    }

    // The same while the login waits on the gateway and nothing is asked.
    let (code, lines, scene) = while_the_login_waits(|mut to_cli| {
        writeln!(to_cli, "{NONSENSE}").unwrap();
        Some(to_cli)
    });
    assert_eq!((code, lines), (FAILED, vec![error_line("internal", said)]));
    assert!(scene.state().contains(r#""state":"disconnected""#));
}

// Security rule: the gateway words the questions, and its wording reaches
// the app without control characters and never too long for a line.
#[test]
fn a_question_reaches_the_app_clean_and_short_enough() {
    // What the app is asked when the gateway's password question has this
    // label and this message.
    let asked = |label: &str, message: &str| {
        let mut scene = Scene::usual();
        let mut script = gateway_script();
        script.form[1].0.label = label.to_string();
        script.form[1].0.message = Some(message.to_string());
        scene.gateway = FakeEngine::new(script);
        let (code, lines, _) = drive(&scene, answering(&[PASSWORD]));
        assert_eq!((code, lines.len()), (0, 2), "{lines:?}");
        match decode(&lines[0]).unwrap() {
            CliMessage::Prompt { label, message, .. } => (label, message.unwrap()),
            other => panic!("{other:?}"),
        }
    };
    let units = |text: &str| text.encode_utf16().count();

    let (label, message) = asked("Pass\u{1b}[2J\u{202e}word", "Try\u{1b}[1A again\u{202e}.");
    assert_eq!(
        (label.as_str(), message.as_str()),
        ("Pass[2Jword", "Try[1A again.")
    );

    // At the bound everything is passed on; past it, the start is.
    let (label, message) = asked(&"l".repeat(200), &"m".repeat(1000));
    assert_eq!((label, message), ("l".repeat(200), "m".repeat(1000)));
    let (label, message) = asked(&"l".repeat(201), &"m".repeat(1001));
    assert_eq!((label, message), ("l".repeat(200), "m".repeat(1000)));
    // Far past it, where the question would not have fitted in a line.
    let (label, message) = asked(&"l".repeat(70_000), &"m".repeat(70_000));
    assert_eq!((units(&label), units(&message)), (200, 1000));
    // The cut is between characters, and counted as the app counts.
    let wide = "\u{1f512}";
    let (label, message) = asked(&format!("{}{wide}", "l".repeat(199)), &wide.repeat(501));
    assert_eq!((label, message), ("l".repeat(199), wide.repeat(500)));
}

/// A login that asks for the password and then panics.
struct Panics;

impl LoginEngine for Panics {
    fn login(
        &self,
        _: &Gateway,
        prompts: &mut Prompts<'_>,
        _: &Cancel,
        _: &LogSink,
    ) -> Result<Session, LoginError> {
        prompts.ask(&gateway_script().form[1].0)?;
        panic!("made up, to see how connect --json ends");
    }
}

// The app is always told how it ended, even when something panics.
#[test]
fn a_panic_still_ends_with_an_error_line() {
    let scene = Scene::usual();
    let engine = || Box::new(Panics) as Box<dyn LoginEngine>;
    let (code, lines, _) = drive_through(&scene, &engine, answering(&[PASSWORD]));
    let said = "Something went wrong inside UBC VPN while logging in.";
    assert_eq!(code, FAILED);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[1], error_line("internal", said));
    assert!(scene.state().contains(r#""state":"disconnected""#));
}

// A user who gave up before the service was contacted claims nothing: the
// service is not even looked for.
#[test]
fn a_cancel_before_the_service_is_contacted_claims_nothing() {
    let look_for_service = |scene: &Scene| {
        let platform = || Ok(scene.rig.fake.platform(&scene.rig.root));
        let engines = |_: &Policy| Ok(Box::new(scene.gateway.clone()) as Box<dyn LoginEngine>);
        let (cancel, mut typist) = (Cancel::new(), Typist::typing(&[Some(PASSWORD)]));
        cancel.cancel();
        let mut err = Vec::new();
        let nobody = crate::interrupt::Unwatched;
        let limits = brief();
        let ended = start(
            &platform,
            crate::connect::Which::default(),
            &engines,
            &mut typist,
            &cancel,
            limits,
            &nobody,
            &mut err,
        );
        let stop = ended.err().expect("cancelled");
        assert_eq!(
            (stop.exit, stop.code),
            (CANCELLED, LoginErrorCode::Cancelled)
        );
        assert!(!scene.gateway_was_asked());
    };
    let mut scene = Scene::usual();
    look_for_service(&scene);
    // Nobody owns the service yet, so another user can still claim it.
    scene.rig.claim_as_someone_else();
    scene.service = None;
    look_for_service(&scene);
}

/// Standard input that panics when it is read.
struct Broken;

impl std::io::Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("made up, to see what a reader that panics leaves behind");
    }
}

// A reader of standard input that panics still cancels: the login is not
// left waiting on the gateway with nobody able to stop it.
#[test]
fn a_reader_that_panics_cancels_the_login() {
    let scene = Scene::usual();
    let platform = || Ok(scene.rig.fake.platform(&scene.rig.root));
    let begun = Arc::new(AtomicBool::new(false));
    let engines = |_: &Policy| {
        let (asks, begun) = (false, begun.clone());
        Ok(Box::new(TooLate { asks, begun }) as Box<dyn LoginEngine>)
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let input = BufReader::new(Broken);
    let code = connect(
        &platform,
        crate::connect::Which::default(),
        &engines,
        input,
        brief(),
        &mut out,
        &mut err,
    );
    let line = format!("{}\n", error_line("cancelled", CANCELLED_LINE));
    assert_eq!((code, String::from_utf8(out).unwrap()), (CANCELLED, line));
}

/// An app that changes the settings when the password is asked, as the "Save
/// password" choice beside that question does, then answers as [`answering`].
fn changing_at_the_password(
    scene: &Scene,
    settings: String,
    answers: &'static [&'static str],
) -> impl FnOnce(FromCli, PipeWriter) -> Vec<String> + Send + 'static + use<> {
    let file = scene.rig.root.join("settings/settings.json");
    move |lines, mut to_cli| {
        let mut answers = answers.iter();
        let mut seen = Vec::new();
        for line in lines {
            let line = line.unwrap();
            if let Ok(CliMessage::Prompt { id, kind, .. }) = decode(&line) {
                if kind == PromptKind::Password {
                    std::fs::write(&file, &settings).unwrap();
                }
                answer(&mut to_cli, id, answers.next().unwrap());
            }
            seen.push(line);
        }
        seen
    }
}

const WRONG: &str = "wrong-password-0000";

fn saved_entry() -> Option<(String, String)> {
    use ubc_vpn_core::profiles::ProfileId;

    let keyring = crate::keys::test::fake().secrets();
    let saved = keyring.load(ProfileId::first().as_str()).unwrap()?;
    Some((saved.username, saved.password.expose().to_string()))
}

// Saving turned on at the password question counts for this login: that is
// what the words beside the choice say.
#[test]
fn a_password_is_saved_when_saving_is_turned_on_at_the_question() {
    let off = format!(r#"{{"username":"alice",{ROUTES}}}"#);
    let on = format!(r#"{{"username":"alice","save_password":true,{ROUTES}}}"#);
    let scene = Scene::new(Some(&off), "");
    let app = changing_at_the_password(&scene, on, &[PASSWORD, CODE]);
    let (code, lines, _) = drive(&scene, app);
    assert_eq!(code, 0, "{lines:?}");
    let expected = ("alice".to_string(), PASSWORD.to_string());
    assert_eq!(saved_entry(), Some(expected));
}

// And saving turned off there counts too, whatever it was when the login began.
#[test]
fn no_password_is_saved_when_saving_is_turned_off_at_the_question() {
    let off = format!(r#"{{"username":"alice",{ROUTES}}}"#);
    let on = format!(r#"{{"username":"alice","save_password":true,{ROUTES}}}"#);
    let scene = Scene::new(Some(&on), "");
    let app = changing_at_the_password(&scene, off, &[PASSWORD, CODE]);
    let (code, lines, _) = drive(&scene, app);
    assert_eq!(code, 0, "{lines:?}");
    assert_eq!(saved_entry(), None);
}

// Left off, it stays off.
#[test]
fn no_password_is_saved_when_saving_stays_off() {
    let off = format!(r#"{{"username":"alice",{ROUTES}}}"#);
    let scene = Scene::new(Some(&off), "");
    let (code, lines, err) = drive(&scene, answering(&[PASSWORD, CODE]));
    assert_eq!(code, 0, "{lines:?}");
    assert_eq!(saved_entry(), None);
    // Nothing was asked of the settings lock either, which may be stuck or
    // missing: nothing is waited for or reported to someone who did not ask.
    assert_eq!(err, "");
    let lock = scene.rig.root.join("settings/settings.json.lock");
    assert!(!lock.exists(), "the settings lock was taken");
}

// The look without the lock does not settle it: the choice as it stands
// under the lock does, so a change made while waiting for the lock counts.
#[test]
fn saving_turned_off_while_waiting_for_the_lock_saves_nothing() {
    use ubc_vpn_core::profiles::ProfileId;

    let off = format!(r#"{{"username":"alice",{ROUTES}}}"#);
    let on = format!(r#"{{"username":"alice","save_password":true,{ROUTES}}}"#);
    let scene = Scene::new(Some(&on), "");
    let dir = scene.rig.root.join("settings");
    let held = crate::settings_lock::change_within(&dir, Duration::from_secs(5)).unwrap();
    let file = dir.join("settings.json");
    let holder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        std::fs::write(&file, off).unwrap();
        drop(held);
    });
    let mut err = Vec::new();
    let first = ProfileId::first();
    crate::passwords::keep(&dir, &first, "alice", &Secret::new(PASSWORD), &mut err);
    holder.join().unwrap();
    assert_eq!(saved_entry(), None);
    assert_eq!(String::from_utf8(err).unwrap(), "");
}

// A password is saved only after it worked, however saving was turned on.
#[test]
fn a_refused_password_is_never_saved() {
    let off = format!(r#"{{"username":"alice",{ROUTES}}}"#);
    let on = format!(r#"{{"username":"alice","save_password":true,{ROUTES}}}"#);
    // Turned on at the question.
    let scene = Scene::new(Some(&off), "");
    let app = changing_at_the_password(&scene, on.clone(), &[WRONG, CODE]);
    let (code, lines, _) = drive(&scene, app);
    assert_eq!(code, LOGIN_REFUSED, "{lines:?}");
    assert_eq!(saved_entry(), None);
    // On from the start.
    let scene = Scene::new(Some(&on), "");
    let (code, lines, _) = drive(&scene, answering(&[WRONG, CODE]));
    assert_eq!(code, LOGIN_REFUSED, "{lines:?}");
    assert_eq!(saved_entry(), None);
}

// The app's flow remembers the username as the terminal's does: after
// "done", and not after an error.
#[test]
fn the_username_the_app_sent_is_remembered_after_done() {
    let scene = Scene::new(Some(&format!("{{{ROUTES}}}")), "");
    let before = saved(&scene);
    let wrong: &[&str] = &["alice", "wrong-password-0000", CODE];
    let (code, _, _) = drive(&scene, answering(wrong));
    assert_eq!((code, saved(&scene)), (LOGIN_REFUSED, before));

    let (code, lines, _) = drive(&scene, answering(&["alice", PASSWORD, CODE]));
    assert_eq!((code, lines.len()), (0, 4), "{lines:?}");
    assert_eq!(saved(&scene)["username"], "alice");
}

// For the app as in a terminal: a saved password answers its question, so
// the app is asked only for the code, and the password is in no line it
// is sent. One the app typed is saved after `done`.
#[test]
fn the_app_is_not_asked_for_a_saved_password() {
    use ubc_vpn_core::profiles::ProfileId;

    let settings = format!(r#"{{"username":"alice","save_password":true,{ROUTES}}}"#);
    let scene = Scene::new(Some(&settings), "");
    let (code, lines, _) = drive(&scene, answering(&[PASSWORD, CODE]));
    assert_eq!((code, lines.len()), (0, 3), "{lines:?}");
    let keyring = crate::keys::test::fake().secrets();
    let kept = keyring.load(ProfileId::first().as_str()).unwrap().unwrap();
    assert_eq!(
        (kept.username.as_str(), kept.password.expose()),
        ("alice", PASSWORD)
    );
    assert_eq!(scene.rig.run(&["disconnect"]).0, 0);

    // A new service, whose gateway takes a new login; the saved password
    // is the one from before.
    let scene = Scene::new(Some(&settings), "");
    let (code, lines, _) = drive(&scene, answering(&[CODE]));
    assert_eq!((code, lines.len()), (0, 2), "{lines:?}");
    assert!(lines[0].contains(r#""kind":"code""#), "{lines:?}");
    assert!(lines.iter().all(|line| !line.contains(PASSWORD)));
}

// The app discards the client's standard error, so a password that could not
// be saved must reach it as a line of its own, or it would never know. The
// connect itself goes ahead.
#[test]
fn the_app_is_told_when_a_password_could_not_be_saved() {
    use ubc_vpn_core::profiles::ProfileId;

    let settings = format!(r#"{{"username":"alice","save_password":true,{ROUTES}}}"#);
    let scene = Scene::new(Some(&settings), "");
    let fake = crate::keys::test::fake();
    fake.fail_writes_to(ProfileId::first().as_str(), true);
    let (code, lines, _) = drive(&scene, answering(&[PASSWORD, CODE]));
    assert_eq!(code, 0, "{lines:?}");
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert_eq!(lines[2], r#"{"type":"password_not_saved"}"#);
    assert_eq!(lines[3], r#"{"type":"done"}"#);
    assert!(lines.iter().all(|line| !line.contains(PASSWORD)));
    assert_eq!(scene.rig.run(&["disconnect"]).0, 0);

    // Saved as it should be: no such line.
    fake.fail_writes_to(ProfileId::first().as_str(), false);
    let scene = Scene::new(Some(&settings), "");
    let (code, lines, _) = drive(&scene, answering(&[PASSWORD, CODE]));
    assert_eq!((code, lines.len()), (0, 3), "{lines:?}");
    assert!(lines.iter().all(|line| !line.contains("not_saved")));
}

// The app's connect, the one it starts by itself at sign-in, for
// auto-connect and after a session ends, sends the method saved in the
// profile. One that ignored it would send `alice@app` here and be refused.
// With the passcode method the code is asked for through the app, as a
// question of its own before the password, and is never in a line the app
// is sent.
#[test]
fn the_apps_connect_uses_the_saved_method() {
    let mut scene = Scene::new(
        Some(&format!(r#"{{"username":"alice@call",{ROUTES}}}"#)),
        "",
    );
    let mut script = gateway_script();
    script.form[0].1 = Secret::new("alice@call");
    let mut code = script.form[1].clone();
    (code.0.kind, code.1) = (ubc_vpn_core::login::PromptKind::Code, Secret::new(CODE));
    script.form.push(code);
    scene.gateway = FakeEngine::new(script.clone());
    let (exit, lines, err) = drive(&scene, answering(&[PASSWORD, CODE]));
    assert_eq!(exit, 0, "{err} {lines:?}");
    let sent = scene.gateway.answers();
    assert_eq!(sent[0].1.expose(), "alice@call");

    let mut scene = Scene::new(
        Some(&format!(r#"{{"username":"alice@000000",{ROUTES}}}"#)),
        "",
    );
    script.form[0].1 = Secret::new("alice@975310");
    scene.gateway = FakeEngine::new(script);
    let (exit, lines, err) = drive(&scene, answering(&["975310", PASSWORD, CODE]));
    assert_eq!(exit, 0, "{err} {lines:?}");
    assert!(
        lines[0].contains(r#""kind":"code","label":"Duo passcode""#),
        "{}",
        lines[0]
    );
    assert!(
        lines.iter().all(|line| !line.contains("975310")),
        "{lines:?}"
    );
}
