<p align="center"><img src="static/description/banner.png" alt="Odoo Security Scanner: 39 Security Checks, a Security Score and One-Click Fixes for Odoo 20" width="100%"></p>

# Odoo Security scanner: 39 Security Checks, a Security Score and One-Click Fixes for Odoo 20

Find the security gaps in your Odoo database before attackers do. 39 checks across users, rights, server settings, data exposure, automation, modules, audit coverage and custom code, one security score, one-click fixes, and findings tracked to an owner.

Octaverse Security Auditor is a free, open-source module by [Octaverse](https://octaverse.live) for Odoo 20 Community and Enterprise.

> **Step-by-step guide:** [the Odoo security audit checklist](https://octaverse.live/knowledge-hub/odoo-security-audit-checklist), with screenshots, a 5:49 video walkthrough and a free [Odoo Security Checklist (Excel)](https://github.com/octaverse-live/knowledge-hub/raw/refs/heads/main/Odoo_Security_Checklist.xlsx).

## Screenshots

<p align="center"><img src="static/description/screenshots/01.jpg" alt="Odoo 20 Security Auditor: The security dashboard: score, findings by severity and category, trend" width="100%"><br><em>The security dashboard: score, findings by severity and category, trend</em></p>

<p align="center"><img src="static/description/screenshots/03.jpg" alt="Odoo 20 Security Auditor: A critical finding: a guessable admin password" width="100%"><br><em>A critical finding: a guessable admin password</em></p>

<p align="center"><img src="static/description/screenshots/06.jpg" alt="Odoo 20 Security Auditor: SQL injection found in custom code, with file and line" width="100%"><br><em>SQL injection found in custom code, with file and line</em></p>

<p align="center"><img src="static/description/screenshots/08.jpg" alt="Odoo 20 Security Auditor: Executive summary PDF" width="100%"><br><em>Executive summary PDF</em></p>

## Features

- **39 checks** in nine categories:
  - *Users and authentication*: guessable passwords, internal users without 2FA, stale users, old or never-expiring
    API keys, short minimum password length, the 'admin' login in use.
  - *Privileges*: too many administrators, non-administrators who can export, portal users with internal groups,
    users allowed in every company.
  - *Access rights*: custom models without access rules, portal or public write or delete access, disabled rules,
    public read access to every record.
  - *Server configuration*: database manager reachable, weak master password, no dbfilter, proxy mode, workers,
    HTTPS, developer mode.
  - *Data exposure*: public attachments on business records, open sign-up, mail servers without TLS.
  - *Automation*: server actions with code written in the interface, custom scheduled actions running as admin.
  - *Modules*: demo data, test or developer modules, custom modules without author or version.
  - *Audit coverage* (with the free Octaverse Audit Log): log installed, hash chain verified, sensitive models audited.
  - *Custom code*: see the code scanner below.
- **Security score** out of 100. Weighted by severity (critical 20, high 10, medium 4, low 1), with diminishing
  returns for repeats of one check and a cap of 40 per category. Accepted risks count half.
- **Findings** that persist across scans: the same problem stays one record, a fixed one closes on its own (and is
  marked verified when it was fixed in the app), and one that comes back reopens.
- **One-click fixes** for require 2FA, archive stale users, revoke old API keys, make attachments private and set the
  minimum password length. Every fix is confirmed first, from a finding or from a selection in the list.
- **Decisions**: owner, due date, accept a risk with a reason, an approver and an expiry (at most a year), or mark a
  false positive. Expired acceptances reopen. Everything is in the chatter.
- **Custom code scanner**: reads the Python and XML of every non-standard module and reports SQL injection, public
  routes calling sudo(), csrf=False on POST, t-raw and Markup on formatted strings, eval/exec and hardcoded secrets,
  with file and line.
- **Reports**: dashboard, executive summary and detailed PDF, Excel export (findings, checks, summary), a baseline
  to compare scans against, and the result of every check (failed, passed, not checked with the reason).
- **Schedule and alerts**: weekly configuration scan, monthly code scan, an email for new critical findings and an
  optional weekly digest.

## Checks change nothing

Checks only read. Passwords are tested against a few obvious guesses (the login, "admin", "demo") with Odoo's own
hashing; nothing is stored. Nothing changes until someone confirms a fix.

## The scanner in CI

`static_scan.py` doesn't import Odoo, so it runs in any pipeline:

    python3 static_scan.py path/to/addons --fail-on high      # exit code 1 on high or critical
    python3 static_scan.py path/to/addons --json

## Access

A **Security Auditor** group (implied by Settings administrators) runs scans and manages findings and checks.

## Configuration

*Settings › Security Auditor*: weekly digest. *Security Auditor › Configuration › Check Library*: severity, limits
(days, counts) and active checks. Checks that can't apply on Odoo.sh are skipped there.

## Limits

A scanner finds common, known problems. It is not a penetration test and doesn't replace one, a code review, or
keeping Odoo and the server up to date.

## In the guide

The guide walks through a real scenario in Odoo 20. Jump to:

- [Why Databases Drift](https://octaverse.live/knowledge-hub/odoo-security-audit-checklist#why)
- [Get a Baseline Score](https://octaverse.live/knowledge-hub/odoo-security-audit-checklist#scan)
- [Users, Passwords, 2FA](https://octaverse.live/knowledge-hub/odoo-security-audit-checklist#checklist-users)
- [Privileges and Access](https://octaverse.live/knowledge-hub/odoo-security-audit-checklist#checklist-rights)

## FAQ

### How do I check my Odoo database for security problems?

Install the module and run a scan from Security Auditor. It runs 39 read-only checks and gives a security score out of 100, with every finding explained.

### Does the scan change anything?

No. Checks only read. Nothing changes until someone confirms a fix.

### Can the code scanner run in CI?

Yes. static_scan.py doesn't import Odoo, so it runs in any pipeline and can fail the build on high or critical findings.

## Requirements

- Odoo 20.0, Community or Enterprise (tested on both)
- Depends on: Settings, Discuss

## Installation

1. Clone the repository (`git clone -b 20.0 https://github.com/octaverse-live/security.git`) and add it to your addons path, or install the
   module from the [Odoo Apps store](https://apps.odoo.com/apps/modules/20.0/octaverse_security_auditor).
2. Restart Odoo, turn on developer mode, then *Apps › Update Apps List*.
3. Search for **Octaverse Security Auditor** and click **Activate**.

## Running the tests

```bash
odoo-bin -d <database> -i octaverse_security_auditor --test-tags /octaverse_security_auditor --stop-after-init
```

19 automated tests, run on Odoo 20 Community and Enterprise.

## More in this repository

- **[Octaverse Audit Log](../octaverse_audit_log/)**: A tamper-evident audit trail for Odoo 20: who changed, exported, printed or opened what, and when. Guide: [The Odoo 20 audit log: who changed what, and when](https://octaverse.live/knowledge-hub/odoo-audit-log-who-changed-what).

## Other free Odoo 20 apps by Octaverse

- [Sales and credit apps for Odoo 20](https://github.com/octaverse-live/sales): credit limits, credit holds, late-payment interest, card surcharges and quote conversion tracking.
- [Purchasing apps for Odoo 20](https://github.com/octaverse-live/purchase): competitive RFQs with bid comparison, and vendor bills recorded before the goods arrive.
- [Approvals and payment controls apps for Odoo 20](https://github.com/octaverse-live/approvals): multi-level approval workflows and vendor bank account change control.
- [Shipping and inventory apps for Odoo 20](https://github.com/octaverse-live/shipping): carrier rate shopping, EasyPost, dual units and offcuts, and multi-warehouse sourcing.

## Support

Questions and bug reports: open an issue in this repository or write to
[support@octaverse.live](mailto:support@octaverse.live). More Odoo guides on the [Octaverse knowledge hub](https://octaverse.live/knowledge-hub/).

## License

LGPL-3.
