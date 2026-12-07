# Architecture

NOX is split into a hardware-free core and a thin layer that drives external
tools. That split is the main design rule: anything that can be tested without a
wireless card must live in the core.

```
nox/
├── cli.py            argparse entry points: scan, report, doctor, interactive
├── parser.py         airodump-ng CSV and terminal output -> Target objects
├── report.py         Target list -> versioned JSON / Markdown / HTML
├── models/target.py  the single data object shared by every module
├── scanner/
│   ├── airodump.py   interactive live table (drives airodump-ng)
│   └── capture.py    fixed-duration capture with an injectable runner
├── core/
│   ├── dependencies.py  which-based doctor for the external binaries
│   ├── database.py      SQLite history of targets and captures
│   ├── config.py        paths and constants
│   └── ui.py            colours and terminal helpers
├── interface/manager.py monitor mode and interface selection
└── attacks/          WPA handshake, PMKID, WPA3, decloak, evil twin
```

## Data flow

```
airodump-ng ──CSV──> parser.parse_airodump_csv ──> list[Target]
                                                      │
                         report.ScanReport.create ────┤
                                                      ├── to_json  (schema 1)
                                                      ├── to_markdown
                                                      └── to_html
```

## Testing strategy

- Parsers and reports are pure functions: tests feed fixtures and compare output.
- `run_scan` accepts a `runner` callable; tests pass a fake that writes a CSV,
  which exercises command building, temporary directories and error paths.
- `check_tools` accepts a `which` callable; tests simulate full and empty systems.
- The interactive menu is excluded from coverage because it blocks on `input()`.

## Adding a new data source

1. Produce `Target` objects (or extend the model and bump the report schema).
2. Keep parsing pure and add a fixture under `tests/fixtures/`.
3. Render through `ScanReport` so every output format keeps working.

## Adding an attack module

Keep it under `nox/attacks/`, take the interface and target as arguments, never
hard-code an interface name, and return a result object instead of printing. The
interactive menu is the only place that prints.
