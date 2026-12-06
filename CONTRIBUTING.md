# Contributing to NOX WiFi Auditor

NOX is a modular wireless auditing framework, and most of the value comes from the modules — so a new attack module, a better parser, or a fix for an adapter that refuses to enter monitor mode are all genuinely useful contributions.

**Only test against networks you own or have written permission to assess.** Pull requests that include real captures, handshakes, credentials, MAC addresses, or SSIDs from other people's networks will be closed.

## Project layout

```text
nox/
├── core/       # Config, SQLite database, UI helpers, colours
├── interface/  # Monitor mode, channel control, interface selection
├── scanner/    # airodump-ng parsing and live target tracking
├── attacks/    # wpa, wpa3, pmkid, eviltwin, decloak
├── models/     # Target and other data objects
└── tools/      # Thin wrappers around external binaries
```

A new attack should live in its own file under `nox/attacks/`, expose a small `run(...)`-style entry point, and be wired into the menu in `nox/main.py`.

## Local checks

You do not need wireless hardware to run the checks CI runs:

```bash
python -m compileall -q nox nox-auditor.py
pip install ruff && ruff check .
```

For a real run, use Kali or Parrot with an adapter that supports monitor mode and packet injection:

```bash
sudo apt install aircrack-ng wireless-tools hcxdumptool reaver python3-flask
sudo python3 nox-auditor.py
```

## Guidelines

- **Keep modules independent.** No module should assume another has already configured an interface.
- **Never hard-code an interface name.** Always go through `InterfaceManager`.
- **Use the UI helpers.** Print through `nox/core/ui.py` (`print_status`, `print_success`, `print_warning`, `print_error`) so output stays consistent.
- **Clean up after yourself.** Terminate background processes and restore managed mode in a `finally` block.
- **Record findings in SQLite** rather than printing them only, so they survive the session.
- **Document dependencies.** If a module shells out to a new binary, add it to the installation section of the README.

## Pull requests

- [ ] `ruff check .` passes
- [ ] Tested manually on your own lab network, with the distro and adapter named in the description
- [ ] No captures, keys, or third-party network data committed
- [ ] Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`)

## Reporting bugs

Use the bug report template and include your distro, kernel, adapter chipset, and the exact command you ran. If the issue is a security problem in NOX itself, contact the maintainer privately (see the README) instead of opening a public issue.

By contributing you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
