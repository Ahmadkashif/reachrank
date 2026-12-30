# Data

## Security advisories (OSV)

- **File:** https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip (39,176,956 bytes), fetched 2026-12-31, one download with `curl` and a generic client name.
- **Terms page read:** https://raw.githubusercontent.com/google/osv.dev/master/docs/data.md, which lists each source with its licence. For Python packages these are:
  - GitHub Advisory Database, CC-BY 4.0
  - PyPI Advisory Database, CC-BY 4.0 (also read: https://raw.githubusercontent.com/pypa/advisory-database/main/LICENSE, "Attribution 4.0 International")
- **In this repo:** the database is not. `src/reachrank/bundled/results.json.gz` holds the id, title, score and package of the findings, with our own results next to them. The titles are unchanged, or the first sentence of the description where there is no title.
- **Credit:** GitHub Advisory Database and PyPI Advisory Database contributors, https://creativecommons.org/licenses/by/4.0/

## Fixes

201 commits that the advisories link, from GitHub's public `.diff` pages, fetched 2026-12-31, one per second. **Not in this repo.** Only names of functions that they changed are kept.

## Projects used for measuring

Source archives of the tags in `scripts/projects.json` from GitHub, and their packages from PyPI, fetched 2026-12-31. They have their own open source licences. **None of their code is in this repo.** Only names of modules and functions, and counts, are kept.

## Made up for this project

The shop, its two packages and its three advisories in `src/reachrank/bundled/example`, and everything in the tests.
