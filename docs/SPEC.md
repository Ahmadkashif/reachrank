# reachrank: spec

**User:** a developer of a Python project who gets a long list of known holes in packages and has to decide what to fix first.

**Core idea:** follow calls from the project's own code to the functions that each fix changed, and sort by that.

## Criteria

1. Matches installed versions with public advisories, and joins records of the same hole.
2. Finds the unsafe function from the fix, also when the installed file differs from the fixed one.
3. Follows imports, calls, inheritance, tables of functions and built names, and shows the path. Guesses are marked as guesses.
4. Ranks reached holes before more severe ones that are not reached. Unknown is shown as unknown.
5. States how often it misses a function that really runs, on projects that were not used to design it.
6. Is compared with sorting by severity and with looking at imports only.
7. The demo runs offline in under a minute and writes one self-contained page.

## Out of scope

Packages in C or Rust, other languages, deployment settings, whether an attacker can control the input, and automatic upgrades.
