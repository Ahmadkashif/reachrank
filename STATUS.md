# Status: done

- **Tests, from a clean copy:** `19 passed in 0.14s`
- **Demo:** `uv run reachrank demo` (under a second, offline, same page from a clean copy)
- **Full measurements:** commands in the README, about 20 minutes. Run on 2026-12-31. A second evaluation of the same recordings gave the same result.

| Criterion | Evidence |
|---|---|
| 1. Matching and joining | `test_advisories_match_versions_and_aliases_are_joined`; severity formula agrees with GitHub's word in 3,522 of 3,523 advisories |
| 2. Unsafe function from the fix | `test_fix_is_mapped_to_the_function_it_changed` (replaced, added, drifted code); 139 of 244 held-out findings located |
| 3. Following calls, with guesses marked | 9 tests of imports, methods, inheritance, dispatch and callbacks |
| 4. Order | `test_reached_hole_goes_before_a_more_severe_one` |
| 5. Miss rate | 530 of 6,518 functions that ran (8%), 2% to 24% by project, first run on 8 held-out projects |
| 6. Baselines | ran in the first 36: 17, by import 6, by severity 4 |
| 7. Demo page | no requests, no overflow at 1200, 390 and 320 px |

## Known gaps

- Only 23 of 244 findings can be set aside. The gain is in the order.
- 103 of 244 findings have no known unsafe function.
- Plug-ins loaded through entry points are not followed. This causes the worst miss rates.
- Two test suites did not run in full: datasette stopped at a time limit, and some tests that need a network failed.
- Advisory titles are quoted unchanged, so a few contain long dashes.
