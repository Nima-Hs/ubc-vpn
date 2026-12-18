//! One connection object of the library, and the four ways the library
//! calls back into Rust: for a log line, to judge a certificate, to fill in
//! a login form, and to find the gateway's address.
//!
//! The library gets one pointer to hand back in every callback. It points to
//! a [`Context`], which is boxed when the handle is made, never moves, and is
//! freed only after the library has freed the handle. It is never null.
//!
//! A panic in a callback never unwinds into the library: each entry point
//! catches it and answers with the library's value for failure.

use std::cell::{Cell, RefCell};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::marker::PhantomData;
use std::net::SocketAddrV4;
#[cfg(unix)]
use std::os::fd::{AsRawFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};

use ubc_vpn_core::redact::Secret;

use super::{
    AddrInfo, AuthForm, CmdPipe, FormOpt, IpInfo, Library, OC_CMD_CANCEL, OC_CMD_DETACH,
    OC_FORM_OPT_IGNORE, SplitInclude, VpnInfo,
};

#[link(name = "ubc_vpn_shim", kind = "static")]
unsafe extern "C" {
    /// In `shim.c`: formats a progress line and calls
    /// [`ubc_vpn_progress_line`] with it.
    fn ubc_vpn_progress(privdata: *mut c_void, level: c_int, fmt: *const c_char, ...);
}

/// The user agent the library sends in every request to the gateway, with
/// its own version added after it (" v9.21"). One value, the same on every
/// system.
///
/// It must start with `AnyConnect`. Since about 2026-12-16 UBC's gateway
/// answers the AnyConnect XML login with 404 unless the user agent starts
/// with `AnyConnect`. The library then falls back to the older HTML login,
/// which refuses an `@` in the username, so a Duo suffix such as `@app`
/// fails with "Invalid character in User-Name". See "User agent" in
/// `docs/architecture.md`.
pub const USER_AGENT: &CStr = match CStr::from_bytes_with_nul(
    concat!("AnyConnect UBC VPN ", env!("CARGO_PKG_VERSION"), "\0").as_bytes(),
) {
    Ok(agent) => agent,
    Err(_) => panic!("the user agent has one NUL, at its end"),
};

/// Whether a log line is all of what the library logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineState {
    /// The whole line.
    Whole,
    /// The line did not fit the shim's buffer and was cut. A secret in it
    /// may be cut too, and a cut secret matches no registered one: treat
    /// the line as holding part of one.
    Cut,
    /// The line could not be formatted. What arrives may be its beginning,
    /// or nothing.
    Failed,
}

/// Receives each line the library logs, with its `PRG_*` level. A line may
/// hold a secret: an engine passes it to `LogSink::log` and nowhere else.
pub type Lines = Box<dyn Fn(c_int, &CStr, LineState) + Send + Sync>;

/// Judges the gateway's certificate, given its `pin-sha256:` hash.
pub type Judge = Box<dyn FnMut(&str) -> bool>;
/// Fills in a login form. It may borrow, because filling in means asking the
/// user, through something the caller of a login lends for that one login.
pub type Fill<'a> = Box<dyn FnMut(&mut Form<'_>) -> FormAnswer + 'a>;
/// Says where to connect for a host name and port, or refuses with `None`.
pub type Resolve = Box<dyn FnMut(&str, u16) -> Option<SocketAddrV4>>;

/// What the library is to call back into.
pub struct Callbacks<'a> {
    /// Every log line.
    pub lines: Lines,
    /// Only `true` lets the connection go on.
    pub certificate: Judge,
    pub form: Fill<'a>,
    /// Says where to connect for a host name and port the library wants to
    /// reach, or refuses with `None`. Every connection the library makes to
    /// a new host or port comes through here first.
    pub resolve: Resolve,
}

impl Callbacks<'_> {
    /// Logs to `lines` and refuses everything else: every certificate, every
    /// form and every address.
    pub fn refusing(lines: Lines) -> Self {
        Self {
            lines,
            certificate: Box::new(|_| false),
            form: Box::new(|_| FormAnswer::Fail),
            resolve: Box::new(|_, _| None),
        }
    }
}

/// What the library's `privdata` points to for the life of a handle.
pub struct Context<'a> {
    lines: Lines,
    certificate: RefCell<Judge>,
    form: RefCell<Fill<'a>>,
    resolve: RefCell<Resolve>,
    /// Whether the certificate callback ran and accepted, since it was last
    /// cleared.
    accepted: Cell<bool>,
    /// The handle this belongs to, once there is one.
    handle: Cell<Option<(Library, *mut VpnInfo)>>,
}

impl<'a> Context<'a> {
    /// Boxes the callbacks, so that their address never changes.
    pub fn new(callbacks: Callbacks<'a>) -> Box<Self> {
        Box::new(Self {
            lines: callbacks.lines,
            certificate: RefCell::new(callbacks.certificate),
            form: RefCell::new(callbacks.form),
            resolve: RefCell::new(callbacks.resolve),
            accepted: Cell::new(false),
            handle: Cell::new(None),
        })
    }

    /// The pointer the library is given. Never null.
    pub fn privdata(&self) -> *mut c_void {
        std::ptr::from_ref(self).cast_mut().cast()
    }
}

/// Runs `body` on the context behind `privdata`. Answers `failure` if the
/// pointer is null or `body` panics, so that nothing unwinds into C.
///
/// # Safety
///
/// `privdata` must be null or point to a live [`Context`], and the call must
/// be on the thread that owns it.
unsafe fn enter<T>(privdata: *mut c_void, failure: T, body: impl FnOnce(&Context<'_>) -> T) -> T {
    if privdata.is_null() {
        return failure;
    }
    // SAFETY: by the contract above it points to a live `Context`.
    let context = unsafe { &*privdata.cast::<Context<'_>>() };
    catch_unwind(AssertUnwindSafe(|| body(context))).unwrap_or(failure)
}

/// Called by `shim.c` with one formatted log line. `state` is one of the
/// `UBC_VPN_LINE_*` values there.
///
/// # Safety
///
/// As for [`enter`], and `line` must be null or a NUL-terminated string
/// valid for the call.
#[unsafe(no_mangle)]
unsafe extern "C" fn ubc_vpn_progress_line(
    privdata: *mut c_void,
    level: c_int,
    line: *const c_char,
    state: c_int,
) {
    if line.is_null() {
        return;
    }
    // A value the shim does not send is read as the cautious one.
    let state = match state {
        0 => LineState::Whole,
        2 => LineState::Failed,
        _ => LineState::Cut,
    };
    // SAFETY: the caller keeps the contract of `enter`, and `line` is a
    // NUL-terminated string for this call.
    unsafe {
        let line = CStr::from_ptr(line);
        enter(privdata, (), |context| (context.lines)(level, line, state));
    }
}

/// `openconnect_validate_peer_cert_vfn`: zero accepts. Anything that goes
/// wrong rejects.
///
/// # Safety
///
/// As for [`enter`]. The library calls it on the handle's own thread.
unsafe extern "C" fn validate_peer_cert(privdata: *mut c_void, _reason: *const c_char) -> c_int {
    let body = |context: &Context<'_>| {
        context.accepted.set(false);
        let Some((library, raw)) = context.handle.get() else {
            return 1;
        };
        // SAFETY: `raw` is the live handle that is calling this, on its
        // own thread. The answer is null or a NUL-terminated string that
        // belongs to the handle, and is copied at once.
        let hash = unsafe {
            let hash = (library.get_peer_cert_hash)(raw);
            if hash.is_null() {
                return 1;
            }
            CStr::from_ptr(hash).to_string_lossy().into_owned()
        };
        // A callback already running cannot be entered again.
        let Ok(mut judge) = context.certificate.try_borrow_mut() else {
            return 1;
        };
        let accepted = judge(&hash);
        context.accepted.set(accepted);
        if accepted { 0 } else { 1 }
    };
    // SAFETY: the caller keeps the contract of `enter`.
    unsafe { enter(privdata, 1, body) }
}

/// `openconnect_process_auth_form_vfn`. Anything that goes wrong is
/// `OC_FORM_RESULT_ERR`.
///
/// # Safety
///
/// As for [`enter`], and `form` must be null or a form of the library's that
/// is valid for the call.
unsafe extern "C" fn process_auth_form(privdata: *mut c_void, form: *mut AuthForm) -> c_int {
    let body = |context: &Context<'_>| {
        let (Some((library, _)), false) = (context.handle.get(), form.is_null()) else {
            return FormAnswer::Fail as c_int;
        };
        let mut form = Form {
            library,
            raw: form,
            life: PhantomData,
        };
        let Ok(mut fill) = context.form.try_borrow_mut() else {
            return FormAnswer::Fail as c_int;
        };
        fill(&mut form) as c_int
    };
    // SAFETY: the caller keeps the contract of `enter`.
    unsafe { enter(privdata, FormAnswer::Fail as c_int, body) }
}

/// `openconnect_getaddrinfo_vfn`. It asks the resolve callback, and answers
/// only with what the system's own `getaddrinfo` makes of the address that
/// callback gives: the library frees the answer with `freeaddrinfo`.
///
/// # Safety
///
/// As for [`enter`]; `node` and `service` must be null or NUL-terminated
/// strings, and `res` null or valid to write a pointer to.
unsafe extern "C" fn resolve(
    privdata: *mut c_void,
    node: *const c_char,
    service: *const c_char,
    _hints: *const AddrInfo,
    res: *mut *mut AddrInfo,
) -> c_int {
    let body = |context: &Context<'_>| {
        if node.is_null() || service.is_null() || res.is_null() {
            return system::EAI_FAIL;
        }
        // SAFETY: both are NUL-terminated strings for this call.
        let (host, port) = unsafe { (CStr::from_ptr(node), CStr::from_ptr(service)) };
        let port = port.to_str().ok().and_then(|port| port.parse().ok());
        let (Ok(host), Some(port)) = (host.to_str(), port) else {
            return system::EAI_FAIL;
        };
        let Ok(mut resolve) = context.resolve.try_borrow_mut() else {
            return system::EAI_FAIL;
        };
        match resolve(host, port) {
            // SAFETY: `res` is valid to write a pointer to.
            Some(address) => unsafe { system::numeric(address, res) },
            None => system::EAI_FAIL,
        }
    };
    // SAFETY: the caller keeps the contract of `enter`.
    unsafe { enter(privdata, system::EAI_FAIL, body) }
}

/// What a form callback tells the library. The values are the library's
/// `OC_FORM_RESULT_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormAnswer {
    /// The form is filled in: send it.
    Submit = 0,
    /// The user gave up.
    Cancel = 1,
    /// The form cannot be answered.
    Fail = -1,
}

/// What kind of field a form has, by the library's `OC_FORM_OPT_*` type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    Password,
    Select,
    Hidden,
    Other,
}

/// One field of a login form, copied out of the library's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub kind: FieldKind,
    pub name: String,
    pub label: String,
    /// The library flags it `OC_FORM_OPT_IGNORE`: not to be shown or filled.
    pub ignored: bool,
}

/// A login form the library is showing, for the length of one callback.
pub struct Form<'a> {
    library: Library,
    raw: *mut AuthForm,
    life: PhantomData<&'a mut AuthForm>,
}

/// Overwrites `bytes` with zeros in a way the compiler must keep, though
/// nothing reads them afterwards.
fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned reference to one byte that
        // nothing else can reach during the write.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Copies one of the library's strings, or `None` if it has none.
///
/// # Safety
///
/// `text` must be null or a NUL-terminated string valid for the call.
unsafe fn copied(text: *const c_char) -> Option<String> {
    if text.is_null() {
        return None;
    }
    // SAFETY: not null, so by the contract above a NUL-terminated string.
    let text = unsafe { CStr::from_ptr(text) };
    Some(text.to_string_lossy().into_owned())
}

impl Form<'_> {
    fn raw(&self) -> &AuthForm {
        // SAFETY: the library keeps the form alive for the callback, which
        // is as long as this `Form` lives.
        unsafe { &*self.raw }
    }

    /// The pointers to the fields, in the form's order.
    fn options(&self) -> Vec<*mut FormOpt> {
        let mut options = Vec::new();
        let mut next = self.raw().opts;
        while !next.is_null() {
            options.push(next);
            // SAFETY: a non-null link in the form's list points to a field
            // that lives as long as the form.
            next = unsafe { (*next).next };
        }
        options
    }

    /// What the gateway says alongside the form.
    pub fn message(&self) -> Option<String> {
        // SAFETY: a string of the form's, alive for the callback.
        unsafe { copied(self.raw().message) }
    }

    /// The gateway's error text. A form shown again with one set is a
    /// rejection of what was sent before.
    pub fn error(&self) -> Option<String> {
        // SAFETY: a string of the form's, alive for the callback.
        unsafe { copied(self.raw().error) }
    }

    /// Whether the form asks for a choice of group.
    pub fn asks_for_group(&self) -> bool {
        !self.raw().authgroup_opt.is_null()
    }

    /// The form's fields, in order.
    pub fn fields(&self) -> Vec<Field> {
        let field = |option: *mut FormOpt| {
            // SAFETY: from `options`, so it is a live field of this form,
            // and its strings are null or NUL-terminated.
            let (option, name, label) = unsafe {
                let option = &*option;
                (option, copied(option.name), copied(option.label))
            };
            let kind = match option.kind {
                1 => FieldKind::Text,
                2 => FieldKind::Password,
                3 => FieldKind::Select,
                4 => FieldKind::Hidden,
                _ => FieldKind::Other,
            };
            Field {
                kind,
                name: name.unwrap_or_default(),
                label: label.unwrap_or_default(),
                ignored: option.flags & OC_FORM_OPT_IGNORE != 0,
            }
        };
        self.options().into_iter().map(field).collect()
    }

    /// Fills in the field at `index` of [`fields`](Self::fields). False if
    /// there is no such field, the value has a NUL in it, or the library
    /// refuses.
    ///
    /// The library takes its own copy of the value and keeps it until it
    /// frees the form. The copy made here to hand it over is wiped.
    pub fn answer(&mut self, index: usize, value: &Secret) -> bool {
        let Some(option) = self.options().get(index).copied() else {
            return false;
        };
        let set = self.library.set_option_value;
        // SAFETY: `option` is a live field of this form, and `text` is a
        // NUL-terminated string the library copies.
        let taken = lend_wiped(value, |text| unsafe { set(option, text) == 0 });
        // The wiped copy is dropped here.
        taken.is_some_and(|(taken, _wiped)| taken)
    }
}

/// Lends `call` a NUL-terminated copy of `value`, then wipes the copy. The
/// answer is what `call` returned, with the buffer the copy was in, which by
/// then holds only zeros; the caller drops it. `None`, and nothing is
/// copied or called, if the value has a NUL in it: C would read it as a
/// shorter value than the one given.
fn lend_wiped<T>(value: &Secret, call: impl FnOnce(*const c_char) -> T) -> Option<(T, Vec<u8>)> {
    if value.expose().contains('\0') {
        return None;
    }
    let mut text = CString::new(value.expose()).ok()?.into_bytes_with_nul();
    let result = call(text.as_ptr().cast());
    wipe(&mut text);
    Some((result, text))
}

/// What the gateway assigned to a tunnel, copied out of the library as text.
/// Every field but `gateway_addr` is the gateway's say and must be checked
/// before it is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpInfoCopy {
    pub address: Option<String>,
    pub netmask: Option<String>,
    pub dns: Vec<String>,
    pub mtu: c_int,
    pub split_includes: Vec<String>,
    /// The address the connection went to, as the library found it.
    pub gateway_addr: Option<String>,
}

/// One `openconnect_info`, freed on drop. It is not `Send`: the thread that
/// makes it makes every library call on it.
///
/// Every handle is made the way the engine's rules ask of all of them: the
/// system's certificate store is not trusted, so that the certificate
/// callback is the judge; IPv6 is off; and every address comes from the
/// resolve callback.
pub struct Handle<'a> {
    library: Library,
    raw: *mut VpnInfo,
    /// What the library holds as `privdata`. Freed after the handle.
    context: *mut Context<'a>,
    /// The write end of the command pipe, made with the handle.
    pipe: CommandPipe,
    /// Holds the pipe for other threads while the handle is alive.
    stopper: Stopper,
    /// The tunnel device handed over with [`setup_tun_fd`](Self::setup_tun_fd).
    /// The library uses it until the handle is freed, and never closes it
    /// when no script is set. So the handle owns it and closes it in `drop`,
    /// after the library has freed the handle, which on a tunnel is after
    /// the main loop has returned. Closing it removes the device.
    #[cfg(unix)]
    device: Cell<Option<OwnedFd>>,
}

/// Tells a handle to stop what it is waiting for, from any thread, with no
/// `unsafe`: it holds the handle's command pipe only while the handle lives.
/// The handle takes the pipe back, under the same lock a write holds, before
/// it frees itself. So a stop that comes late writes nothing, and can never
/// reach a pipe that is closed or a number that is something else by then.
#[derive(Clone, Default)]
pub struct Stopper(Arc<Mutex<Option<CommandPipe>>>);

impl Stopper {
    /// Writes `OC_CMD_CANCEL`. `None` if the handle is gone, and then
    /// nothing was written; otherwise whether the write worked.
    pub fn cancel(&self) -> Option<bool> {
        self.send(OC_CMD_CANCEL)
    }

    /// Writes `OC_CMD_DETACH`, which stops a tunnel and leaves its session
    /// valid at the gateway. The answer is as for [`cancel`](Self::cancel).
    pub fn detach(&self) -> Option<bool> {
        self.send(OC_CMD_DETACH)
    }

    fn send(&self, command: u8) -> Option<bool> {
        let pipe = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: a pipe is here only while its handle is alive: `drop`
        // takes it out, under this lock, before it frees the handle.
        (*pipe).map(|pipe| unsafe { pipe.send(command) })
    }

    fn hold(&self, pipe: Option<CommandPipe>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = pipe;
    }
}

impl<'a> Handle<'a> {
    /// Makes a handle that calls back into `callbacks`.
    pub fn new(library: Library, callbacks: Callbacks<'a>) -> Option<Self> {
        let context = Box::into_raw(Context::new(callbacks));
        // SAFETY: the library is loaded. The user agent is a NUL-terminated
        // string the library copies; the callbacks have the signatures the
        // library declares, and one may be absent; `context` is not null and
        // stays valid until `drop` has freed the handle.
        let raw = unsafe {
            (library.vpninfo_new)(
                USER_AGENT.as_ptr(),
                Some(validate_peer_cert),
                None,
                Some(process_auth_form),
                Some(ubc_vpn_progress),
                context.cast(),
            )
        };
        // From here `drop` frees both, in the right order.
        let handle = Self {
            library,
            raw,
            context,
            pipe: CommandPipe(0),
            stopper: Stopper::default(),
            #[cfg(unix)]
            device: Cell::new(None),
        };
        if raw.is_null() {
            return None;
        }
        // Every handle gets its command pipe here, and only here. The library
        // would make a second pipe over the first without closing it, and a
        // cancel written to the first would be lost. And it must have one:
        // freeing a handle that never made a pipe closes file descriptor 0,
        // whatever that is by then, because the library leaves the field
        // for the pipe at zero and then closes it.
        // SAFETY: `raw` is a live handle used on its own thread.
        let pipe = unsafe { (library.setup_cmd_pipe)(raw) };
        #[cfg(windows)]
        let failed = pipe == usize::MAX;
        #[cfg(not(windows))]
        let failed = pipe < 0;
        if failed {
            // Without a pipe the handle cannot be freed safely, for the
            // reason above. It is left as it is, never used and never freed.
            std::mem::forget(handle);
            return None;
        }
        let mut handle = handle;
        handle.pipe = CommandPipe(pipe);
        handle.stopper.hold(Some(handle.pipe));
        handle.context().handle.set(Some((library, raw)));
        // SAFETY: `raw` is a live handle on its own thread, and `resolve`
        // has the signature the library declares.
        let ipv4_only = unsafe {
            (library.set_system_trust)(raw, 0);
            (library.override_getaddrinfo)(raw, Some(resolve));
            (library.disable_ipv6)(raw) == 0
        };
        ipv4_only.then_some(handle)
    }

    fn context(&self) -> &Context<'a> {
        // SAFETY: `context` came from `Box::into_raw` in `new` and is freed
        // only in `drop`.
        unsafe { &*self.context }
    }

    /// `openconnect_parse_url`: zero, or a negative errno.
    pub fn parse_url(&self, url: &CStr) -> c_int {
        // SAFETY: `raw` is a live handle used on its own thread, and `url`
        // is a NUL-terminated string the library copies.
        unsafe { (self.library.parse_url)(self.raw, url.as_ptr()) }
    }

    /// `openconnect_obtain_cookie`: logs in. Zero when the gateway has
    /// issued a cookie. The record of the certificate callback is cleared
    /// first, so that afterwards it speaks for this connection only.
    pub fn obtain_cookie(&self) -> c_int {
        self.context().accepted.set(false);
        // SAFETY: `raw` is a live handle used on its own thread.
        unsafe { (self.library.obtain_cookie)(self.raw) }
    }

    /// Whether the certificate callback ran and accepted since the last
    /// connection began. The library calls it only for a certificate its
    /// own verification did not accept, so a login that succeeded without
    /// this being true was not judged by a pin and must be thrown away.
    pub fn certificate_accepted(&self) -> bool {
        self.context().accepted.get()
    }

    /// The session cookie, copied out of the handle at once.
    pub fn cookie(&self) -> Option<Secret> {
        // SAFETY: `raw` is a live handle used on its own thread. The answer
        // is null or a NUL-terminated string that belongs to the handle.
        unsafe { copied((self.library.get_cookie)(self.raw)) }.map(Secret::new)
    }

    /// `openconnect_set_cookie`: the session to open a tunnel with. False if
    /// the cookie has a NUL in it or the library refuses. The library keeps
    /// its own copy; the one made here to hand it over is wiped.
    pub fn set_cookie(&self, cookie: &Secret) -> bool {
        let set = self.library.set_cookie;
        let raw = self.raw;
        // SAFETY: `raw` is a live handle used on its own thread, and `text`
        // is a NUL-terminated string the library copies.
        let taken = lend_wiped(cookie, |text| unsafe { set(raw, text) == 0 });
        taken.is_some_and(|(taken, _wiped)| taken)
    }

    /// `openconnect_disable_dtls`: the tunnel uses its TLS connection only.
    /// Call it before connecting. True on success.
    pub fn disable_dtls(&self) -> bool {
        // SAFETY: `raw` is a live handle used on its own thread.
        unsafe { (self.library.disable_dtls)(self.raw) == 0 }
    }

    /// `openconnect_make_cstp_connection`: opens the tunnel's connection to
    /// the gateway with the cookie. Zero on success, or a negative errno. The
    /// record of the certificate callback is cleared first, as for a login.
    pub fn make_cstp_connection(&self) -> c_int {
        self.context().accepted.set(false);
        // SAFETY: `raw` is a live handle used on its own thread.
        unsafe { (self.library.make_cstp_connection)(self.raw) }
    }

    /// What the gateway assigned, copied out of the handle at once: the
    /// library may free it once the main loop runs. Before a connection it
    /// is empty, and `None` only if the library has none to give. All of it
    /// but `gateway_addr` is the gateway's say.
    pub fn ip_info(&self) -> Option<IpInfoCopy> {
        let mut info: *const IpInfo = std::ptr::null();
        let mut ignored: *const c_void = std::ptr::null();
        let mut also_ignored: *const c_void = std::ptr::null();
        // SAFETY: `raw` is a live handle used on its own thread, and the
        // three pointers are valid to write to. What comes back is null or a
        // structure of the library's, alive until the main loop runs; it is
        // copied before this returns.
        unsafe {
            let result =
                (self.library.get_ip_info)(self.raw, &mut info, &mut ignored, &mut also_ignored);
            if result != 0 || info.is_null() {
                return None;
            }
            let info = &*info;
            let mut split_includes = Vec::new();
            let mut next = info.split_includes;
            while !next.is_null() {
                let route: &SplitInclude = &*next;
                split_includes.extend(copied(route.route));
                next = route.next;
            }
            Some(IpInfoCopy {
                address: copied(info.addr),
                netmask: copied(info.netmask),
                dns: info.dns.iter().filter_map(|dns| copied(*dns)).collect(),
                mtu: info.mtu,
                split_includes,
                gateway_addr: copied(info.gateway_addr),
            })
        }
    }

    /// `openconnect_setup_tun_device` with no script and no name: creates
    /// the tunnel device and changes nothing else, no route and no DNS.
    /// Zero on success. Needs the rights to create a device.
    pub fn setup_tun_device(&self) -> c_int {
        // SAFETY: `raw` is a live handle used on its own thread. Both
        // strings may be null, and are.
        unsafe { (self.library.setup_tun_device)(self.raw, std::ptr::null(), std::ptr::null()) }
    }

    /// The tunnel device's name, copied, once there is a device.
    pub fn ifname(&self) -> Option<String> {
        // SAFETY: `raw` is a live handle used on its own thread. The answer
        // is null or a NUL-terminated string that belongs to the handle.
        unsafe { copied((self.library.get_ifname)(self.raw)) }
    }

    /// `openconnect_setup_tun_fd`: hands the library a tunnel device the
    /// engine opened itself, with no script. Zero on success, or a negative
    /// errno. macOS and Linux only.
    ///
    /// The handle keeps `device` and closes it when it is dropped, after the
    /// library has freed the handle; the library makes it close-on-exec and
    /// non-blocking. It is kept even when the library fails: by then the
    /// library may hold its number. A handle takes one device; a second is
    /// refused with `-EBUSY` and closed at once, unseen by the library.
    #[cfg(unix)]
    pub fn setup_tun_fd(&self, device: OwnedFd) -> c_int {
        /// `EBUSY`, which is 16 on macOS and on Linux.
        const EBUSY: c_int = 16;
        let held = self.device.take();
        if held.is_some() {
            self.device.set(held);
            return -EBUSY;
        }
        let fd = device.as_raw_fd();
        // Before the call, so the descriptor stays open for as long as the
        // library may use the number: until `drop` has freed the handle.
        self.device.set(Some(device));
        // SAFETY: `raw` is a live handle used on its own thread, and `fd` is
        // an open descriptor that the handle owns and keeps open until the
        // library has freed the handle.
        unsafe { (self.library.setup_tun_fd)(self.raw, fd) }
    }

    /// `openconnect_mainloop`: runs the tunnel until it ends, and answers
    /// with why, as a negative errno. Gives up reconnecting after
    /// `reconnect_timeout` seconds, trying every `reconnect_interval`.
    pub fn mainloop(&self, reconnect_timeout: c_int, reconnect_interval: c_int) -> c_int {
        // SAFETY: `raw` is a live handle used on its own thread.
        unsafe { (self.library.mainloop)(self.raw, reconnect_timeout, reconnect_interval) }
    }

    /// The write end of the handle's command pipe. There is one per handle,
    /// made with it, and the handle closes both ends when it is dropped.
    pub fn command_pipe(&self) -> CommandPipe {
        self.pipe
    }

    /// What another thread uses to stop this handle. It works until the
    /// handle is dropped and does nothing afterwards.
    pub fn stopper(&self) -> Stopper {
        self.stopper.clone()
    }
}

impl Drop for Handle<'_> {
    fn drop(&mut self) {
        // First, so that no other thread writes to the pipe while or after
        // the library closes it. This waits for a write that is under way.
        self.stopper.hold(None);
        if !self.raw.is_null() {
            // SAFETY: `raw` came from `openconnect_vpninfo_new` and is freed
            // once. The library may call back while freeing, so the context
            // goes last.
            unsafe { (self.library.vpninfo_free)(self.raw) };
        }
        // Only now, with nothing left in the library that could use its
        // number: the library never closes a device it was handed when no
        // script is set. Closing it removes the device.
        #[cfg(unix)]
        drop(self.device.take());
        // SAFETY: `context` came from `Box::into_raw` in `new`, and nothing
        // can reach it now that the handle is gone.
        drop(unsafe { Box::from_raw(self.context) });
    }
}

/// The write end of a handle's command pipe. It may go to another thread,
/// which is how a login that is waiting is told to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandPipe(CmdPipe);

impl CommandPipe {
    /// Writes one command byte, such as `OC_CMD_CANCEL`. False if the write
    /// failed.
    ///
    /// # Safety
    ///
    /// The handle the pipe came from must still be alive: it closes the
    /// pipe when it is dropped, and the number may then belong to something
    /// else.
    pub unsafe fn send(self, command: u8) -> bool {
        // SAFETY: by the contract above the pipe is open, and one byte is
        // read from `command`.
        unsafe { system::write_byte(self.0, command) }
    }
}

#[cfg(test)]
mod tests {
    // UBC's gateway answers the XML login with 404 unless the user agent
    // starts with "AnyConnect". The stand-in gateway does the same, so the
    // tests that log in through the library fail too if this changes.
    #[test]
    fn the_user_agent_starts_with_anyconnect() {
        let agent = super::USER_AGENT.to_str().expect("the user agent is text");
        assert!(agent.starts_with("AnyConnect "), "{agent}");
        assert_eq!(
            agent,
            concat!("AnyConnect UBC VPN ", env!("CARGO_PKG_VERSION"))
        );
    }

    // Security rule: the copy of an answer made to hand it to the library
    // does not stay in memory. This shows that `wipe` zeroes what it is
    // given. It cannot show that a compiler may not remove the writes, since
    // reading the buffer back is itself a reason to keep them: that is what
    // the volatile writes are for.
    #[test]
    fn wipe_leaves_only_zeros() {
        let mut text = b"NOT-A-REAL-PASSWORD\0".to_vec();
        super::wipe(&mut text);
        assert_eq!(text, [0; 20]);
    }

    // Security rule: an answer's copy is wiped once it has been handed over.
    // This is the path `Form::answer` takes: the callee sees the whole
    // value, and the buffer that comes back holds nothing.
    #[test]
    fn a_lent_copy_is_whole_while_lent_and_wiped_afterwards() {
        use std::ffi::CStr;
        let value = ubc_vpn_core::redact::Secret::new("NOT-A-REAL-PASSWORD");
        // SAFETY: the pointer is the NUL-terminated copy, valid in the call.
        let read = |text| unsafe { CStr::from_ptr(text) }.to_bytes().to_vec();
        let (seen, left) = super::lend_wiped(&value, read).expect("no NUL in it");
        assert_eq!(seen, b"NOT-A-REAL-PASSWORD");
        assert_eq!(left, [0; 20]);
    }

    // Security rule: a value with a NUL in it is refused whole. C would stop
    // reading at the NUL, and a shorter value than the one typed would go.
    #[test]
    fn a_value_with_a_nul_is_not_lent_at_all() {
        let mut called = false;
        for text in ["some\0one", "\0", "someone\0"] {
            let value = ubc_vpn_core::redact::Secret::new(text);
            assert!(super::lend_wiped(&value, |_| called = true).is_none());
        }
        assert!(!called);
    }
}

/// The system's own name lookup and pipe write.
mod system {
    use std::ffi::{c_char, c_int};
    use std::net::SocketAddrV4;

    use super::{AddrInfo, CString, CmdPipe};

    const AF_INET: c_int = 2;
    const SOCK_STREAM: c_int = 1;
    const AI_NUMERICHOST: c_int = 0x4;
    #[cfg(windows)]
    const AI_NUMERICSERV: c_int = 0x8;
    #[cfg(target_os = "macos")]
    const AI_NUMERICSERV: c_int = 0x1000;
    #[cfg(all(unix, not(target_os = "macos")))]
    const AI_NUMERICSERV: c_int = 0x400;

    /// The lookup failed for good: `EAI_FAIL`, as this system numbers it.
    #[cfg(windows)]
    pub(super) const EAI_FAIL: c_int = 11003;
    #[cfg(target_os = "macos")]
    pub(super) const EAI_FAIL: c_int = 4;
    #[cfg(all(unix, not(target_os = "macos")))]
    pub(super) const EAI_FAIL: c_int = -4;

    #[cfg(windows)]
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn getaddrinfo(
            node: *const c_char,
            service: *const c_char,
            hints: *const AddrInfo,
            res: *mut *mut AddrInfo,
        ) -> c_int;
        fn send(socket: usize, buffer: *const c_char, length: c_int, flags: c_int) -> c_int;
    }

    #[cfg(unix)]
    unsafe extern "C" {
        fn getaddrinfo(
            node: *const c_char,
            service: *const c_char,
            hints: *const AddrInfo,
            res: *mut *mut AddrInfo,
        ) -> c_int;
        fn write(fd: c_int, buffer: *const std::ffi::c_void, count: usize) -> isize;
    }

    /// Has the system turn one IPv4 address and port into the list the
    /// library expects, with no lookup of any name.
    ///
    /// # Safety
    ///
    /// `res` must be valid to write a pointer to.
    pub(super) unsafe fn numeric(address: SocketAddrV4, res: *mut *mut AddrInfo) -> c_int {
        let texts = (
            CString::new(address.ip().to_string()),
            CString::new(address.port().to_string()),
        );
        let (Ok(host), Ok(port)) = texts else {
            return EAI_FAIL;
        };
        // SAFETY: all-zero is a valid `addrinfo`: integers and null pointers.
        let mut hints: AddrInfo = unsafe { std::mem::zeroed() };
        hints.flags = AI_NUMERICHOST | AI_NUMERICSERV;
        hints.family = AF_INET;
        hints.socktype = SOCK_STREAM;
        // SAFETY: the strings are NUL-terminated and outlive the call,
        // `hints` is a valid `addrinfo`, and `res` is valid to write to.
        unsafe { getaddrinfo(host.as_ptr(), port.as_ptr(), &hints, res) }
    }

    /// Writes one byte to the write end of a command pipe.
    ///
    /// # Safety
    ///
    /// `pipe` must be an open command pipe of the library's.
    pub(super) unsafe fn write_byte(pipe: CmdPipe, byte: u8) -> bool {
        let buffer = [byte];
        // SAFETY: `pipe` is open by the contract above, and one byte is read
        // from `buffer`, which outlives the call. On Windows the pipe is a
        // socket.
        #[cfg(windows)]
        let written = unsafe { send(pipe, buffer.as_ptr().cast(), 1, 0) as isize };
        // SAFETY: as above; elsewhere it is a file descriptor.
        #[cfg(unix)]
        let written = unsafe { write(pipe, buffer.as_ptr().cast(), 1) };
        written == 1
    }
}
