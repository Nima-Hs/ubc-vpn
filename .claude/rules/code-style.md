# Code style

For every language here. [rust](rust.md), [typescript](typescript.md) and [scripts](scripts.md) add what differs, and load when a file they cover is opened.

A rule ends with the tool that enforces it in brackets. A rule without one is checked in review. A change brings the items it touches up to the rules. Other older code changes only in a pull request of its own, never mixed with a behaviour change. Its type is `refactor`, or `test`, `docs` or `ci` when that is all it touches.

## Formatting

- The formatter decides the layout. Do not switch it off for a region. [rustfmt, Biome]
- Lines are at most 100 characters. Exempt: a string, URL, path or command that cannot be broken without harm, Markdown (one line per paragraph), and files kept as someone else wrote them. [rustfmt and Biome, for code they can break]
- One blank line between logical steps, none inside one: a value stays with the check that tests it. Never two blank lines together. [rustfmt and Biome, for two together]
- `.editorconfig` has the indentation, line endings and encoding. [pre-commit, for trailing spaces and the final newline]

## Findings

- Fix what a language's linter finds. A language without one is checked in review.
- If a finding is wrong, silence it on the smallest item that has it, with the exact rule name and a reason. Never a bare silence, and never one for a file, crate or project.
- Two exceptions, both with a reason: code built for one OS or feature may allow `dead_code` at its module, and so may a test support module shared by several test programs.
- Turning a rule off in a linter's configuration needs the owner's approval.

## Names

- Use the language's standard casing. A name says what the thing is or does, not its type: `deadline`, not `time_value`.
- Functions are verbs, values and types are nouns, and booleans read as a statement: `is_owner`, `has_ended`.
- A single letter is only for an index, a mathematical variable, a generic type, or a one-line closure.
- Abbreviate only with terms standard in the field: `dns`, `ipc`, `ffi`.
- One thing has one name in the code, the protocol, the help text and the documents.
- Modules and files are plain nouns for what they hold: `route_socket`, `owner`. No `-ing` names, and no `utils`, `helpers`, `misc` or `common`. A name that needs "and" is two modules.

## Documentation comments

- Every public item has one, and so does a private item whose name and body do not explain it. Tests need none: the test's name says what it checks.
- The first paragraph is one sentence on one line, ending in a full stop. It says what the item does or is.
- After a blank line comes what a caller needs and cannot see in the signature: meaning, units, ranges, errors, side effects, what blocks, and what is left after a failure. Do not repeat the types or retell the body.
- A file starts with what it is for, and the rules it keeps if it guards something.

## Comments

- A comment is a whole sentence saying why, or a fact the code cannot show. The reader has not seen the pull request.
- Change a comment with the code it describes. A false comment is a bug.
- No commented-out code. A `TODO` says what must happen and names the issue, or who decides.
- Security reasoning may be as long as it needs. Say it once, where the rule is enforced.

## Functions and files

- A function does one thing. Over 60 lines, look for the function inside it. Over 100, split it or explain in the pull request. Tests, one flat `match` and one list of fields may be longer.
- A comment like `// 2. Set the DNS` marks a function waiting for that name. If the order itself must be seen in one place, as in teardown, the caller is the list of those calls.
- Check and return early. The main path is not nested.
- A number or string with a meaning is a named constant, with its unit in the name or comment: `QUIT_WIND_DOWN_MS`. Plain 0, 1 and test data are exempt.
- Never use a panic, an assertion or an exception as ordinary control flow.
- A file has one responsibility. Past about 600 lines without its tests, check that it does. A long list of checks for one rule stays together.
- Imports are at the top of their file or module.

## Structure

- One fact lives in one place, in the code that owns it. Others ask for it.
- Keep global state minimal. Each global says why it must be one and who may write it.
- Loading a module does nothing a caller did not ask for.
- Check input before starting work. An error says what is wrong and what to do, and never holds a secret ([security](security.md)).
- Use the narrowest honest type: an enum over a string, a checked type over a raw one. A value that crosses a trust boundary is checked once, and the checked type is passed on.
- Add nothing for later: no stubs, placeholder files, unused options or empty sections.

## Tests

- A behaviour change comes with a test that fails without it.
- A test's name is a statement of what holds: `a_refused_login_forgets_the_username`.
- A test may repeat its setup to stay readable. Share only what must change together.

## Documents

- One fact has one home. Elsewhere, write a short summary and a link.
- Short sentences, plain words, no em dash as punctuation. A number says whether it was measured (how, when) or derived (from what).
- A decision costly to reverse gets one file, `docs/decisions/NNNN-title.md`, with the sections of [MADR 4.0](https://adr.github.io/madr/): context, drivers, options compared against the drivers, outcome, consequences. `docs/architecture.md` keeps the result and links to it.
