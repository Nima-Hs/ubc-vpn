---
paths:
  - "**/*.{sh,ps1,nsh,nsi,py}"
  - "packaging/**/*.mjs"
  - ".github/**/*.yml"
---

# Scripts, installer and workflows

Adds to [code style](code-style.md). Rests on the [Google shell guide](https://google.github.io/styleguide/shellguide.html), Microsoft's [approved verbs](https://learn.microsoft.com/en-us/powershell/scripting/developer/cmdlet/approved-verbs-for-windows-powershell-commands), [PEP 8](https://peps.python.org/pep-0008/) and [PEP 257](https://peps.python.org/pep-0257/), and GitHub's [secure use](https://docs.github.com/en/actions/reference/security/secure-use) guide. No tool checks these yet: every rule here is checked in review.

Not taken from the shell guide: 80 columns, rewriting a script over 100 lines (build recipes are long and flat), a `main` function, and underscores in file names (ours use hyphens). Scripts kept as electron-builder wrote them are exempt.

## All scripts

- The file starts with a comment: what it does, `Usage:` with each argument, the environment it reads, what it leaves behind, and any exit status other than 0 and 1. If it must not run on a machine that is kept, it says so.
- Check arguments, tools and checksums before changing anything. Nothing is unpacked, sourced or run before it is verified.
- Errors go to standard error, start with `error:` and say what to do.
- Temporary files go in a folder the script made, and it removes them on exit.

## Shell

- `#!/usr/bin/env bash` and `set -euo pipefail`. Exempt: a file that is sourced, which says "Source it; do not run it", and package scripts.
- Quote expansions. Use `$(...)`, arrays for argument lists, and `local` in functions.
- Functions and variables are `lower_case`; constants and exported variables are `UPPER_CASE`. A function that is not short and obvious has a comment with its arguments and output.
- If you run ShellCheck, silence with `# shellcheck disable=SC1234 # reason`, before one command or function.
- Versions and checksums are in a file of their own (`*.lock`, `*.pin`) where more than one script needs them.

## PowerShell, NSIS, Python and Node

- PowerShell: `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'`. Functions are `Verb-Noun` with an approved verb. Check the exit code of each program it runs.
- NSIS: our own names start with `ubcVpn`, each electron-builder hook says when it runs, and exit codes are named with `!define`.
- Python: for test tools, with the standard library only. Each module and public function has a docstring.
- Node: `packaging/**/*.mjs`, with only what Node itself has. Biome does not cover these files yet; those in `app/` follow [typescript](typescript.md).

## Workflows

- `permissions` is read-only at the top and raised per job. Actions are pinned as [dependencies](dependencies.md) says.
- No `${{ }}` from an event or an input inside `run`. Pass it through `env` and quote the variable.
- A `run` over 30 lines is a script in the repository, where it can be tested.
- A step that does not explain itself has a `name`. A `continue-on-error`, `|| true` or skipped check says why.
