---
paths:
  - "app/**/*.{ts,tsx,mjs,cjs,css}"
  - "app/biome.json"
---

# TypeScript and React

Adds to [code style](code-style.md). Rests on the [Google TypeScript guide](https://google.github.io/styleguide/tsguide.html), and [TSDoc](https://tsdoc.org/) for comments. `app/src/shared/protocol/` is generated and exempt.

## Findings

- `pnpm lint` and `pnpm typecheck` pass. [CI]
- Silence with `// biome-ignore lint/<group>/<rule>: <reason>` on the line before. No `biome-ignore-all`, no `@ts-ignore`. `@ts-expect-error` has a reason and is for tests.

## Types

- No `any`. [Biome `noExplicitAny`] What comes from outside (the client, IPC, files) is `unknown` until one function checks it and returns the real type.
- No `!`. [Biome `noNonNullAssertion`] No `as` but `as const`, or after a check the compiler cannot follow, with a comment.
- States are a union with a tag, not several optional fields. A `switch` over one handles every case.
- Throw only `Error` or a subclass. A failure a user can meet is a value in the return type.

## Names and files

- Files are `kebab-case`; `App.tsx` is the one exception. A unit test is `<topic>.test.ts`, an end-to-end test `<topic>.spec.ts`.
- `camelCase` for values and functions, `PascalCase` for types and components, `UPPER_CASE` for module constants.
- Named exports only, apart from tool configuration and views loaded with `lazy`. Type-only imports say `import type`. [Biome `useImportType`]

## Documentation

- `/** */` on every export, in the third person ("Stops what the app started"). `//` is for the head of a file and inside functions.
- `@param`, `@returns` and `@throws` only for what the types and the summary do not say. No types in them.

## Code

- A component renders one thing. Past 60 lines, move a part into a component or its state into a hook. Rules and formatting are plain functions that a unit test reaches without a window.
- Only `main/` talks to the system. The renderer has the preload script's functions and nothing else.
- A promise is awaited, returned, or marked `void` where its failure is handled inside. An empty `catch` says why.
- No work at import except in the entry files (`main/index.ts`, `preload/index.ts`, `main.tsx`) and programs run on their own.
- Words the user reads are in `src/shared/copy/` and `settings-copy.ts`. Colours and sizes are tokens.
- No `console` outside `scripts/`, unless silenced with a reason. [Biome `noConsole`]
