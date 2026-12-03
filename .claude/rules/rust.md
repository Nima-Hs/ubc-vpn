---
paths:
  - "**/*.rs"
  - "**/Cargo.toml"
  - "**/*.c"
---

# Rust

Adds to [code style](code-style.md). Rests on the [Rust style guide](https://doc.rust-lang.org/style-guide/), the [API Guidelines](https://rust-lang.github.io/api-guidelines/checklist.html), [RFC 430](https://github.com/rust-lang/rfcs/blob/master/text/0430-finalizing-naming-conventions.md) for names, and [RFC 1574](https://rust-lang.github.io/rfcs/1574-more-api-documentation-conventions.html) and the [rustdoc book](https://doc.rust-lang.org/rustdoc/how-to-write-documentation.html) for documentation.

## Formatting and findings

- `cargo fmt` is clean, and so is `cargo clippy -- -D warnings` for the feature sets CI lints. [CI, in the workspace] Other feature sets and `native/probe` are checked in review.
- Silence with `#[expect(lint, reason = "...")]`, which fails once it is not needed. [rustc, for one not needed] Use `#[allow(lint, reason = "...")]` only where the finding appears on some systems or features and not others.
- Wrap comments at 80 characters, not counting the indentation. `cargo fmt` does not.

## Names

- Casing follows RFC 430. [rustc]
- Conversions are `as_` (free), `to_` (costs something) and `into_` (consumes). Getters have no `get_`. (C-CONV, C-GETTER)
- A module's tests, when not inline, are in `<module>_tests.rs` beside it. Tests of the public API are in `tests/`.

## Documentation

- `///` for items and `//!` for crates and modules, in the third person: "Returns the pins", not "Return". A type's summary may be a noun phrase.
- A `pub` function that returns `Result` has `# Errors`: which failures, and what each leaves behind. One that can panic has `# Panics`. A trait's method documents these once, for its implementations.
- Every `unsafe fn` has `# Safety`: what the caller must guarantee. [clippy `missing_safety_doc`, for exported ones]
- Link an item as ``[`Name`]`` where the reader would look it up.
- Examples are optional: no crate here is published, so C-EXAMPLE is not followed.

## Errors and panics

- Code that ships does not panic. It returns a typed error and fails closed. `unwrap` is for tests.
- `expect` in code that ships is for what the code just above proves, and its message states that fact: `expect("the session was just opened")`.
- The platform `suite`, fakes, test support and build scripts may panic: failing is their job. `todo!` and `unimplemented!` are never merged.
- An error is an enum or struct that implements `Error`. Match on it, never on its text. Keep an OS error's code.
- `let _ =` on a `Result` has a comment saying why failing is harmless, unless it is clean-up or output that nobody could act on. [rustc `unused_must_use`, for a result just dropped]

## Unsafe code and C

- Only the engine and platform crates, and the test tool `native/probe`, have `unsafe`. [rustc `unsafe_code`, in the workspace's other crates] The probe is outside the workspace, so the tools named below do not check it: review does.
- Every `unsafe` block has a `// SAFETY:` comment saying why each condition of the call holds. [clippy `undocumented_unsafe_blocks`] The block holds only the calls that need it, in an `unsafe fn` too. [rustc `unsafe_op_in_unsafe_fn`, for a block being there]
- Each foreign call has one wrapper: a safe function, or a type that frees what it owns.
- A C file holds only what Rust cannot do, and says at its top what that is.

## Structure

- A `use` inside a function is only for a name that would clash or that only some builds have.
- Items have the narrowest visibility that works.
- More than seven arguments is a struct. [clippy `too_many_arguments`] Two `bool` arguments in one call are enums. (C-CUSTOM-TYPE)
- A test that changes a `static` puts it back with a guard, so a failing test does too.
