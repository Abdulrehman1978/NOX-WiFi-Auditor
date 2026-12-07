# Launch kit — NOX WiFi Auditor

Posts for the first push. Always lead with the authorized-testing framing: it is
both the honest positioning and what keeps moderators on your side.

## Reddit — r/netsec (Show & Tell)

**Title:** NOX WiFi Auditor 1.0 — scriptable wireless audit reports (JSON/Markdown/HTML)

**Body:**

Most WiFi auditing tools stop at the capture. The annoying part of a real
assessment is everything after it: turning airodump output into something a
client or a colleague can read, consistently, every time.

NOX 1.0 is my take on that. The interactive framework (scanning, handshake and
PMKID capture, WPA3 and evil twin modules) is still there, but the new part is a
small hardware-free core:

- `nox-auditor scan -i wlan0mon -d 60 -f json -o scan.json --authorized`
- `nox-auditor report -i scan.json -f html -o audit.html`
- `nox-auditor report -i capture-01.csv -f md` — works on any old airodump CSV
- `nox-auditor doctor` — checks aircrack-ng, hcxdumptool, hostapd, hashcat and
  prints the exact `apt install` line

Reports list SSID/BSSID/channel/signal/encryption/clients and add plain-language
recommendations (WEP broken, WPA/TKIP deprecated, open networks unencrypted,
WPA3 current). The JSON is versioned (`schema: 1`) so it can feed a ticketing
system.

Design notes that might be interesting here:

- Parsers are pure functions over text, tested with fixtures; the subprocess
  runner is injectable, so the whole pipeline is tested in CI without hardware.
- Scanning requires root, a monitor-mode interface and an explicit `--authorized`
  flag; `--help` carries the legal notice.
- MIT, no runtime dependencies, Python 3.9+.

Repo: https://github.com/abodjmal2004/NOX-WiFi-Auditor

I would especially like feedback from people who deliver wireless assessments:
which fields do you put in a report, and what would make the HTML output usable
for a client?

## Reddit — r/HowToHack (educational framing)

**Title:** I turned my WiFi auditing framework into an installable tool with reports (for your own lab)

**Body:**

Built this for my own lab and cleaned it up for release. It is a framework for
auditing networks you own: monitor mode, scanning, handshake/PMKID capture, and
now a scriptable CLI that produces a report instead of a wall of terminal output.

```bash
pipx install nox-wifi-auditor
nox-auditor doctor
sudo nox-auditor scan -i wlan0mon -d 60 -f html -o lab-audit.html --authorized
```

Two things I learned while packaging it:

1. Parsing airodump CSV is full of traps: duplicate BSSIDs, hidden SSIDs, the
   station section starting mid-file, clients not associated with anything.
2. Testing hardware tools is possible if you separate "build the command" from
   "run the command" — the test suite fakes the runner and writes a fixture CSV.

If you are learning wireless security, start with your own router and a spare
adapter. Do not point this at networks you do not control.

## Hacker News — Show HN

**Title:** Show HN: NOX – scriptable WiFi audit reports from airodump-ng

**Body:**

I maintain a small wireless auditing framework and just cut 1.0. The interesting
part is not the attacks, it is the packaging: the parsers and report renderers
are pure functions, the subprocess layer is injectable, and CI runs the full
pipeline on five Python versions without any wireless hardware.

```bash
nox-auditor report -i capture-01.csv -f html -o audit.html
```

Output includes recommendations per encryption type and a versioned JSON schema.
Scanning is gated behind `--authorized` and root.

Feedback welcome, especially on the report format.

## dev.to

**Title:** Making a hardware-dependent security tool testable

Cover: separating pure parsing from subprocess execution, injectable runners,
fixtures from real airodump output, why reports deserve a schema version, and how
to gate dangerous actions behind explicit flags.

## X / Twitter thread

1. Wireless tools are easy to demo and hard to test. I just packaged mine so the whole pipeline runs in CI without a WiFi card. 🧵
2. The trick: pure parsers over text + an injectable subprocess runner. Tests fake the runner and feed a real airodump CSV fixture.
3. New in 1.0: `nox-auditor scan|report|doctor`, JSON schema 1, Markdown and HTML reports with encryption recommendations.
4. `nox-auditor report -i capture-01.csv -f html` works on captures you already have.
5. Scanning needs root + `--authorized`. Only audit networks you own or have written permission to test.
6. MIT, zero runtime dependencies, Python 3.9+. github.com/abodjmal2004/NOX-WiFi-Auditor

## Telegram (Arabic)

🛡️ **NOX WiFi Auditor 1.0**

أداة فحص شبكات لاسلكية للمختبرات وشبكاتك الخاصة، صارت حزمة جاهزة:

- `nox-auditor doctor` يفحص كل الأدوات ويقول لك شو ناقص
- مسح بمدة محددة وتقرير JSON أو Markdown أو HTML مع توصيات لكل نوع تشفير
- تقدر تحوّل أي ملف CSV قديم من airodump لتقرير كامل
- 31 اختبار وCI على Python 3.9–3.13

⚠️ استخدمها فقط على شبكاتك أو بعد إذن كتابي.

https://github.com/abodjmal2004/NOX-WiFi-Auditor

## Checklist

- [ ] r/netsec Show & Tell (read the rules: project must be your own work, include source)
- [ ] r/HowToHack (educational framing only)
- [ ] Show HN (post between 8–10am ET on a weekday)
- [ ] dev.to article
- [ ] X thread, pin it
- [ ] Reply to every comment for 24 hours
