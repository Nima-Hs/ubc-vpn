//! Windows Management Infrastructure (MI), the C interface to the classes
//! that WMI serves, as `hyperv_rules` needs them: read, create and delete
//! instances of one namespace on this machine.
//!
//! The functions are reached through tables of pointers that `mi.h` declares
//! and `windows-sys` gives untyped, so each is given its type here, as the
//! header has it. Each is called in one wrapper.
//!
//! **Tests** open a session on a GitHub-hosted runner only, as for the
//! filtering platform: the classes this reads include the firewall's.

use std::ptr::{null, null_mut};

use windows_sys::Win32::System::Wmi::{
    MI_Application, MI_Application_InitializeV1, MI_FLAG_NULL, MI_Instance, MI_Operation,
    MI_OperationOptions, MI_RESULT_ACCESS_DENIED, MI_RESULT_ALREADY_EXISTS,
    MI_RESULT_INVALID_CLASS, MI_RESULT_INVALID_NAMESPACE, MI_RESULT_NOT_FOUND, MI_RESULT_OK,
    MI_Result, MI_STRING, MI_STRINGA, MI_Session, MI_StringA, MI_Type, MI_UINT16, MI_UINT32,
    MI_Value,
};

use super::security::wide;
use crate::{Error, Result};

/// A value of a property, as far as it is read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Field {
    Text(String),
    Texts(Vec<String>),
    Number(u32),
    /// No value: empty, or not a property of the instance.
    Null,
    /// A value of a type this does not read, by its MI type.
    Unread(MI_Type),
}

type ApplicationClose = unsafe extern "system" fn(*mut MI_Application) -> MI_Result;
type NewSession = unsafe extern "system" fn(
    *mut MI_Application,
    *const u16,
    *const u16,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
    *mut *mut MI_Instance,
    *mut MI_Session,
) -> MI_Result;
type NewInstance = unsafe extern "system" fn(
    *mut MI_Application,
    *const u16,
    *const core::ffi::c_void,
    *mut *mut MI_Instance,
) -> MI_Result;
type NewOperationOptions =
    unsafe extern "system" fn(*mut MI_Application, u8, *mut MI_OperationOptions) -> MI_Result;
type SessionClose = unsafe extern "system" fn(
    *mut MI_Session,
    *mut core::ffi::c_void,
    Option<unsafe extern "system" fn(*mut core::ffi::c_void)>,
) -> MI_Result;
type InstanceAction = unsafe extern "system" fn(
    *mut MI_Session,
    u32,
    *mut MI_OperationOptions,
    *const u16,
    *const MI_Instance,
    *mut core::ffi::c_void,
    *mut MI_Operation,
);
type QueryInstances = unsafe extern "system" fn(
    *mut MI_Session,
    u32,
    *mut MI_OperationOptions,
    *const u16,
    *const u16,
    *const u16,
    *mut core::ffi::c_void,
    *mut MI_Operation,
);
type OperationClose = unsafe extern "system" fn(*mut MI_Operation) -> MI_Result;
/// `MI_OperationFT.Cancel`: the operation and an `MI_CancellationReason`.
type Cancel = unsafe extern "system" fn(*mut MI_Operation, i32) -> MI_Result;
type GetInstance = unsafe extern "system" fn(
    *mut MI_Operation,
    *mut *const MI_Instance,
    *mut u8,
    *mut MI_Result,
    *mut *const u16,
    *mut *const MI_Instance,
) -> MI_Result;
type InstanceClone =
    unsafe extern "system" fn(*const MI_Instance, *mut *mut MI_Instance) -> MI_Result;
type InstanceDelete = unsafe extern "system" fn(*mut MI_Instance) -> MI_Result;
type AddElement = unsafe extern "system" fn(
    *mut MI_Instance,
    *const u16,
    *const MI_Value,
    MI_Type,
    u32,
) -> MI_Result;
type GetElement = unsafe extern "system" fn(
    *const MI_Instance,
    *const u16,
    *mut MI_Value,
    *mut MI_Type,
    *mut u32,
    *mut u32,
) -> MI_Result;
type OptionsDelete = unsafe extern "system" fn(*mut MI_OperationOptions);
type SetString =
    unsafe extern "system" fn(*mut MI_OperationOptions, *const u16, *const u16, u32) -> MI_Result;

/// Casts the entry `entry` of a function table to its type.
///
/// # Safety
///
/// `T` must be the type `mi.h` gives the entry, and the entry not null.
unsafe fn entry<T: Copy>(entry: isize) -> T {
    assert_eq!(size_of::<T>(), size_of::<isize>(), "a function pointer");
    // SAFETY: the caller promises the type; both are pointer-sized.
    unsafe { std::mem::transmute_copy(&entry) }
}

/// The result of a call. A class or namespace this Windows does not have is
/// [`Error::Unsupported`].
fn checked(code: MI_Result, what: &str) -> Result<()> {
    // The error keeps no code, so the tests' log shows it.
    #[cfg(test)]
    if code != MI_RESULT_OK {
        eprintln!("MANAGEMENT CALL FAILED: {what}: {code}");
    }
    match code {
        MI_RESULT_OK => Ok(()),
        MI_RESULT_INVALID_CLASS | MI_RESULT_INVALID_NAMESPACE => Err(Error::Unsupported),
        MI_RESULT_NOT_FOUND => Err(Error::NotFound),
        MI_RESULT_ALREADY_EXISTS => Err(Error::AlreadyExists),
        MI_RESULT_ACCESS_DENIED => Err(Error::PermissionDenied),
        code => Err(Error::Failed(format!("{what}: management error {code}"))),
    }
}

/// A session with the management service of this machine. Dropping it ends
/// it.
pub(super) struct Management {
    // Boxed: the session and operations refer to where they are.
    application: Box<MI_Application>,
    session: Box<MI_Session>,
}

// SAFETY: MI handles may be used from any thread, one call at a time, and
// the session is never shared, only moved.
unsafe impl Send for Management {}

impl Drop for Management {
    fn drop(&mut self) {
        // SAFETY: both were opened, are closed once, session first; a null
        // callback makes the close wait.
        unsafe {
            let close: SessionClose = entry((*self.session.ft).Close);
            close(&mut *self.session, null_mut(), None);
            let close: ApplicationClose = entry((*self.application.ft).Close);
            close(&mut *self.application);
        }
    }
}

impl Management {
    /// Opens a session with this machine's management service.
    pub(super) fn open() -> Result<Self> {
        #[cfg(any(test, feature = "fake"))]
        if std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted") {
            return Err(Error::Unsupported);
        }
        let mut application = Box::new(MI_Application::default());
        // SAFETY: flags must be 0; a null name and error are allowed, and the
        // application outlives the call.
        let code = unsafe { MI_Application_InitializeV1(0, null(), null_mut(), &mut *application) };
        checked(code, "starting management")?;
        let mut session = Box::new(MI_Session::default());
        // SAFETY: the application is initialised; null protocol, destination,
        // options, callbacks and error mean this machine with the defaults.
        let code = unsafe {
            let new: NewSession = entry((*application.ft).NewSession);
            new(
                &mut *application,
                null(),
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut *session,
            )
        };
        if let Err(error) = checked(code, "opening a management session") {
            // SAFETY: initialised above and closed once.
            unsafe {
                let close: ApplicationClose = entry((*application.ft).Close);
                close(&mut *application);
            }
            return Err(error);
        }
        Ok(Self {
            application,
            session,
        })
    }

    /// Options that name the policy store `store`, or none for the default.
    fn options(&self, store: Option<&str>) -> Result<Options> {
        let Some(store) = store else {
            return Ok(Options(None));
        };
        let mut options = Box::new(MI_OperationOptions::default());
        let application: *const MI_Application = &*self.application;
        // SAFETY: the application is open; options outlive the call.
        let code = unsafe {
            let new: NewOperationOptions = entry((*(*application).ft).NewOperationOptions);
            new(application.cast_mut(), 0, &mut *options)
        };
        checked(code, "making options")?;
        let options = Options(Some(options));
        let (name, value) = (wide("PolicyStore"), wide(store));
        // SAFETY: the options were made above; both strings outlive the call.
        let code = unsafe {
            let raw = options.pointer();
            let set: SetString = entry((*(*raw).ft).SetString);
            set(raw, name.as_ptr(), value.as_ptr(), 0)
        };
        checked(code, "choosing the policy store")?;
        Ok(options)
    }

    /// Reads `names` of every instance of `class` in `namespace`, from the
    /// policy store `store`. A class this Windows does not have is
    /// [`Error::Unsupported`].
    pub(super) fn read(
        &mut self,
        namespace: &str,
        class: &str,
        store: Option<&str>,
        names: &[&str],
    ) -> Result<Vec<Vec<Field>>> {
        let mut rows = Vec::new();
        let names: Vec<Vec<u16>> = names.iter().map(|name| wide(name)).collect();
        self.query(namespace, class, store, &mut |instance| {
            // SAFETY: the instance is live during the call.
            let row = names.iter().map(|name| unsafe { field(instance, name) });
            rows.push(row.collect());
        })?;
        Ok(rows)
    }

    /// Runs `each` on every instance of `class`. Each is live only during it.
    fn query(
        &mut self,
        namespace: &str,
        class: &str,
        store: Option<&str>,
        each: &mut dyn FnMut(*const MI_Instance),
    ) -> Result<()> {
        let options = self.options(store)?;
        let (namespace, dialect) = (wide(namespace), wide("WQL"));
        let query = wide(&format!("SELECT * FROM {class}"));
        let mut operation = MI_Operation::default();
        // SAFETY: the session is open; the strings and options outlive the
        // operation, which is closed below; null callbacks make it
        // synchronous.
        unsafe {
            let start: QueryInstances = entry((*self.session.ft).QueryInstances);
            start(
                &mut *self.session,
                0,
                options.pointer(),
                namespace.as_ptr(),
                dialect.as_ptr(),
                query.as_ptr(),
                null_mut(),
                &mut operation,
            );
        }
        let outcome = results(&mut operation, each);
        // SAFETY: the operation was started above and is closed once.
        unsafe {
            let close: OperationClose = entry((*operation.ft).Close);
            close(&mut operation);
        }
        outcome
    }

    /// Creates an instance of `class` with `fields`, in the default store.
    pub(super) fn create(
        &mut self,
        namespace: &str,
        class: &str,
        fields: &[(&str, Field)],
    ) -> Result<()> {
        let instance = self.new_instance(class)?;
        for (name, value) in fields {
            // SAFETY: the instance was made above and is deleted by `Owned`.
            unsafe { add(instance.0, name, value)? };
        }
        let namespace = wide(namespace);
        self.act(SessionAction::Create, &namespace, instance.0)
    }

    /// Deletes every instance of `class` in the default store whose `key`
    /// field is a text that `doomed` accepts.
    pub(super) fn delete(
        &mut self,
        namespace: &str,
        class: &str,
        key: &str,
        doomed: &dyn Fn(&str) -> bool,
    ) -> Result<()> {
        let mut found = Vec::new();
        let key = wide(key);
        self.query(namespace, class, None, &mut |instance| {
            // SAFETY: the instance is live during the call.
            let Field::Text(name) = (unsafe { field(instance, &key) }) else {
                return;
            };
            let mut copy = null_mut();
            // SAFETY: as above; the copy is deleted by `Owned`.
            let code = unsafe {
                let clone: InstanceClone = entry((*(*instance).ft).Clone);
                clone(instance, &mut copy)
            };
            if doomed(&name) && code == MI_RESULT_OK {
                found.push(Owned(copy));
            } else if code == MI_RESULT_OK {
                drop(Owned(copy));
            }
        })?;
        let namespace = wide(namespace);
        for instance in found {
            match self.act(SessionAction::Delete, &namespace, instance.0) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn new_instance(&mut self, class: &str) -> Result<Owned> {
        let class = wide(class);
        let mut instance = null_mut();
        // SAFETY: the application is open; a null declaration makes a
        // dynamic instance, deleted by `Owned`.
        let code = unsafe {
            let new: NewInstance = entry((*self.application.ft).NewInstance);
            new(
                &mut *self.application,
                class.as_ptr(),
                null(),
                &mut instance,
            )
        };
        checked(code, "making an instance")?;
        Ok(Owned(instance))
    }

    /// Creates or deletes `instance`, and waits for the answer.
    fn act(
        &mut self,
        action: SessionAction,
        namespace: &[u16],
        instance: *const MI_Instance,
    ) -> Result<()> {
        let mut operation = MI_Operation::default();
        // SAFETY: the session is open; the namespace and instance outlive
        // the operation, which is closed below.
        unsafe {
            let table = &*self.session.ft;
            let start: InstanceAction = match action {
                SessionAction::Create => entry(table.CreateInstance),
                SessionAction::Delete => entry(table.DeleteInstance),
            };
            start(
                &mut *self.session,
                0,
                null_mut(),
                namespace.as_ptr(),
                instance,
                null_mut(),
                &mut operation,
            );
        }
        let outcome = results(&mut operation, &mut |_| {});
        // SAFETY: the operation was started above and is closed once.
        unsafe {
            let close: OperationClose = entry((*operation.ft).Close);
            close(&mut operation);
        }
        outcome
    }
}

#[derive(Clone, Copy)]
enum SessionAction {
    Create,
    Delete,
}

/// Takes every result of `operation`, running `each` on each instance.
fn results(operation: &mut MI_Operation, each: &mut dyn FnMut(*const MI_Instance)) -> Result<()> {
    loop {
        let (code, instance, more, result) = next(operation);
        if let Err(error) = checked(code, "reading a result") {
            // Closing an operation that is not finished may wait for it, so
            // it is cancelled and what is left is taken first.
            // SAFETY: the operation was started and is not closed.
            unsafe {
                let cancel: Cancel = entry((*operation.ft).Cancel);
                cancel(operation, 0);
            }
            for _ in 0..DRAIN {
                if next(operation).2 == 0 {
                    break;
                }
            }
            return Err(error);
        }
        if !instance.is_null() {
            each(instance);
        }
        if more == 0 {
            return checked(result, "the operation");
        }
    }
}

/// How many results a cancelled operation may still give before it is
/// closed anyway.
const DRAIN: usize = 64;

/// The next result of `operation`: the call's code, the instance, whether
/// more follow, and the operation's own result once none do.
fn next(operation: &mut MI_Operation) -> (MI_Result, *const MI_Instance, u8, MI_Result) {
    let (mut instance, mut more, mut result) = (null(), 0u8, MI_RESULT_OK);
    let (mut message, mut details) = (null(), null());
    // SAFETY: the operation was started; the out pointers are valid.
    let code = unsafe {
        let get: GetInstance = entry((*operation.ft).GetInstance);
        get(
            operation,
            &mut instance,
            &mut more,
            &mut result,
            &mut message,
            &mut details,
        )
    };
    (code, instance, more, result)
}

/// Operation options, deleted when dropped.
struct Options(Option<Box<MI_OperationOptions>>);

impl Options {
    fn pointer(&self) -> *mut MI_OperationOptions {
        match &self.0 {
            Some(options) => std::ptr::from_ref(&**options).cast_mut(),
            None => null_mut(),
        }
    }
}

impl Drop for Options {
    fn drop(&mut self) {
        let raw = self.pointer();
        if !raw.is_null() {
            // SAFETY: made by `NewOperationOptions` and deleted once.
            unsafe {
                let delete: OptionsDelete = entry((*(*raw).ft).Delete);
                delete(raw);
            }
        }
    }
}

/// An instance this process made or copied, deleted when dropped.
struct Owned(*mut MI_Instance);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: made on the heap by MI and deleted once.
        unsafe {
            let delete: InstanceDelete = entry((*(*self.0).ft).Delete);
            delete(self.0);
        }
    }
}

/// The property `name` of `instance`.
///
/// # Safety
///
/// `instance` must be live for the call, and `name` end with NUL.
unsafe fn field(instance: *const MI_Instance, name: &[u16]) -> Field {
    let mut value = MI_Value::default();
    let (mut kind, mut flags) = (0, 0);
    // SAFETY: the caller promises the instance; the out pointers are valid
    // and a null index is allowed.
    let code = unsafe {
        let get: GetElement = entry((*(*instance).ft).GetElement);
        get(
            instance,
            name.as_ptr(),
            &mut value,
            &mut kind,
            &mut flags,
            null_mut(),
        )
    };
    match code {
        MI_RESULT_OK if flags & MI_FLAG_NULL != 0 => return Field::Null,
        MI_RESULT_OK => {}
        MI_RESULT_NOT_FOUND => return Field::Null,
        _ => return Field::Unread(kind),
    }
    // SAFETY: the type says which member is in use; strings are in the
    // instance's memory, which is live.
    unsafe {
        match kind {
            MI_STRING => Field::Text(text(value.string)),
            MI_STRINGA => Field::Texts(texts(value.stringa.data, value.stringa.size)),
            MI_UINT16 => Field::Number(u32::from(value.uint16)),
            MI_UINT32 => Field::Number(value.uint32),
            other => Field::Unread(other),
        }
    }
}

/// The `size` texts at `data`. MI may give an empty array as a null pointer.
///
/// # Safety
///
/// `data` must be null or point at `size` live pointers, each null or a live
/// NUL-terminated string.
pub(super) unsafe fn texts(data: *const *mut u16, size: u32) -> Vec<String> {
    if data.is_null() || size == 0 {
        return Vec::new();
    }
    // SAFETY: the caller promises `size` live pointers at `data`.
    let items = unsafe { std::slice::from_raw_parts(data, size as usize) };
    // SAFETY: each is null or a live string, as the caller promises.
    items.iter().map(|one| unsafe { text(*one) }).collect()
}

/// The NUL-terminated text at `pointer`.
///
/// # Safety
///
/// `pointer` must be null or a live NUL-terminated string.
pub(super) unsafe fn text(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0;
    // SAFETY: the caller promises a terminated string.
    while unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: as above, `length` units are live.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(pointer, length) })
}

/// Adds the property `name` with `value` to `instance`. MI copies it.
///
/// # Safety
///
/// `instance` must be a live dynamic instance this process owns.
unsafe fn add(instance: *mut MI_Instance, name: &str, value: &Field) -> Result<()> {
    let name = wide(name);
    let mut raw = MI_Value::default();
    let mut texts: Vec<Vec<u16>> = Vec::new();
    let mut pointers: Vec<*mut u16> = Vec::new();
    let kind = match value {
        Field::Text(one) => {
            texts.push(wide(one));
            raw.string = texts[0].as_mut_ptr();
            MI_STRING
        }
        Field::Texts(all) => {
            texts = all.iter().map(|one| wide(one)).collect();
            pointers = texts.iter_mut().map(|one| one.as_mut_ptr()).collect();
            let size = u32::try_from(pointers.len()).map_err(|_| Error::InvalidInput)?;
            raw.stringa = MI_StringA {
                data: pointers.as_mut_ptr(),
                size,
            };
            MI_STRINGA
        }
        Field::Number(number) => {
            raw.uint16 = u16::try_from(*number).map_err(|_| Error::InvalidInput)?;
            MI_UINT16
        }
        Field::Null | Field::Unread(_) => return Err(Error::InvalidInput),
    };
    // SAFETY: the caller promises the instance; the name, value and what it
    // points to outlive the call, and flags 0 make MI copy them.
    let code = unsafe {
        let add: AddElement = entry((*(*instance).ft).AddElement);
        add(instance, name.as_ptr(), &raw, kind, 0)
    };
    drop((texts, pointers));
    checked(code, "setting a property")
}
