## What changed

<!-- One paragraph. Link the issue with "Closes #123". -->

## How it was tested

- [ ] `pytest` passes locally
- [ ] `ruff check .` passes
- [ ] New behaviour has a test (parsers/reports/CLI are hardware-free and must be tested)

## Checklist

- [ ] No interface name, path or BSSID is hard-coded
- [ ] Anything that needs root or hardware is behind an explicit flag
- [ ] Docs/CHANGELOG updated if user-facing
