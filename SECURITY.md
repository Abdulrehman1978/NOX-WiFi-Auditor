# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | yes |
| < 1.0 | no |

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Use GitHub's private
vulnerability reporting on this repository (Security → Report a vulnerability) or
contact the maintainer on Telegram at [@G0C_C](https://t.me/G0C_C). You will get an
acknowledgement within 72 hours and a fix or mitigation plan within 14 days.

## Scope

In scope: command injection through interface names or file paths, unsafe
deserialization of scan reports, report output that allows HTML/script injection,
privilege escalation through the helper scripts.

Out of scope: attacks that require the user to run the tool as root against a
network they do not own, and issues that only affect outdated external tools
(`aircrack-ng`, `hashcat`, …).

## Handling of scan data

Scan reports can contain SSIDs, BSSIDs and client counts, which may be personal
data. Reports are written only where you ask (`-o`), are never uploaded, and the
JSON schema contains no credentials. Handshake and PMKID captures are written by
the external tools, not by this project; protect them like passwords.
