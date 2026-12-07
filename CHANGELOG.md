# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-08

### Added
- `--min-signal`, `--encryption wpa2,wpa3` and `--hide-hidden` filters for both
  `scan` and `report`, sharing one `filter_targets` helper (#6, #10).

### Fixed
- CI runs on ubuntu-22.04 so the Python 3.9 job can find its interpreter.

### Thanks
- [@Abdulrehman1978](https://github.com/Abdulrehman1978) for the filters and tests.

## [1.0.0] - 2026-12-07

First release as an installable package. The interactive framework is unchanged;
everything below is new around it.

### Added
- `pyproject.toml`: installable as `nox-wifi-auditor`, console scripts
  `nox-auditor` and `nox`, Python 3.9+.
- Scriptable CLI: `scan`, `report`, `doctor`, `interactive`.
- `nox.parser`: pure parsers for airodump-ng CSV and terminal output, with
  duplicate handling, hidden SSID labelling and client counting.
- `nox.report`: versioned JSON reports (schema 1), Markdown and standalone HTML,
  with encryption classification and recommendations.
- `nox.core.dependencies`: environment doctor with injectable `which` lookup.
- `nox.scanner.capture`: fixed-duration capture with an injectable runner, so it
  is testable without hardware.
- `--authorized` confirmation before any scan, plus a legal notice in `--help`.
- 31 tests, ruff linting, GitHub Actions matrix on Python 3.9–3.13.
- `SECURITY.md`, `CHANGELOG.md`, architecture notes and a pull request template.

### Changed
- `Target` gained `to_dict` / `from_dict` / `__eq__`, which makes reports and
  comparisons stable.
- `nox-auditor.py` now delegates to the CLI entry point.

### Removed
- Duplicate inline CSV parsing in the interactive scanner is kept for live
  display, but the canonical parser is now `nox.parser`.

[1.1.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v1.1.0
[1.0.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v1.0.0
