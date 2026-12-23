# Changelog

Versions follow [Semantic Versioning](https://semver.org). A rule that starts reporting more is a minor change, because it can add findings to a project that was clean before.

## 0.2.1

### Added
- **Claude Code plugin**: one command installs the skill together with the tool, so nothing else has to be set up.
- **Windows**: scans and the Claude Code plugin work there, and the tests run on it. The guard does not support it yet.
- The skill can report only what a branch adds, and says how to treat accepted findings.

### Fixed
- A test file named just `test.js` or `tests.py` was not recognised, so tests were reported as missing.

### Security
- On Windows, a program such as `git.exe` committed to an audited repository could have run during a scan. Programs are now looked for on `PATH` only.

## 0.2.0

### Added
- **Automatic guard**: `devops-audit guard` stops known malware patterns on clone, pull and push, checks pull requests, and watches your GitHub repositories every day.
- **Local commands** without a model or API key: `scan`, `verify`, `rules`, and an assistant skill.
- `scan --changed-from REF` lists only problems a change adds. The `review` action comments them on a pull request.
- `scan --all-branches` runs the malware and secret rules on every branch.
- `.devops-audit.toml` accepts findings with a reason; `devops-audit baseline` writes the first entries.
- Report version 2 with a status, a reason and the commit for each finding.
- Malware rules MAL-001 to MAL-004.

### Changed
- Every finding is checked against the repository and marked verified, unverified or rejected.
- A credential is verified only if its value looks like one. Findings in examples, test data and CI services are listed as unverified.
- Local scans read up to 50,000 files.

### Fixed
- A README that is a symbolic link was reported as missing.
- Paths in comments, containers and Rust test modules were reported as machine-specific.
- A lockfile left out on purpose, and linters outside Python and JavaScript, were not recognised.

## 0.1.0
- First version: a model-directed audit of a public GitHub repository with a JSON report.
