# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-22

### Fixed
- Internationalized domain names (for example `bücher.de`) no longer time out: the
  name is normalized to punycode once and compared case-insensitively with the reply.
- `--domains ""` now fails with "--domains is empty" instead of using the defaults.
- The README now states the real rule for catching NXDOMAIN rewrites (at least two
  other resolvers answering with addresses).

## [0.1.0] - 2026-12-12

### Added
- DNS packet code, UDP probing of several resolvers in parallel, analysis of
  suspicious answers, command-line interface, tests and CI.
- `REFUSED` state for resolvers that reply but never give an answer.
- README, demo capture and GIF, and a script to render them.
- Validation of the domains given on the command line.

### Fixed
- A NOERROR reply without any address (NODATA) is no longer counted as `ok`
  and can no longer be chosen for the verdict.
- Replies without a timing no longer count as 0 ms in the medians.
