<p align="center"><img src="static/description/banner.png" alt="Odoo Audit Log: Track Who Changed What, and When, in Odoo 20" width="100%"></p>

# Odoo Audit Log: Track Who Changed What, and When, in Odoo 20

See who changed what, and when, in any Odoo model, in a tamper-evident log that nobody can edit.

Octaverse Audit Log is a free, open-source module by [Octaverse](https://octaverse.live) for Odoo 20 Community and Enterprise.

> **Step-by-step guide:** [the Odoo 20 audit log: who changed what, and when](https://octaverse.live/knowledge-hub/odoo-audit-log-who-changed-what), with screenshots, a 5:46 video walkthrough and a free [Audit Coverage Worksheet (Excel)](https://github.com/octaverse-live/knowledge-hub/raw/refs/heads/main/Audit_Coverage_Worksheet.xlsx).

## Screenshots

<p align="center"><img src="static/description/screenshots/02.jpg" alt="Odoo 20 Audit Log: A vendor bank account change with old and new values" width="100%"><br><em>A vendor bank account change with old and new values</em></p>

<p align="center"><img src="static/description/screenshots/04.jpg" alt="Odoo 20 Audit Log: Login history, failed logins included" width="100%"><br><em>Login history, failed logins included</em></p>

<p align="center"><img src="static/description/screenshots/07.jpg" alt="Odoo 20 Audit Log: An audit rule for journal entries" width="100%"><br><em>An audit rule for journal entries</em></p>

<p align="center"><img src="static/description/screenshots/09.jpg" alt="Odoo 20 Audit Log: The hash chain, verified" width="100%"><br><em>The hash chain, verified</em></p>

## Features

- **Audit rules per model**: choose the operations to log (create, change, delete, open, export, print), the fields
  to track (all, only these, all except these), the users to follow, fields to mask, and how long entries are kept.
- **Field-level history**: every change records the old and new value of each field, with readable labels and
  display values (names for links, labels for selections). An **Audit History** action appears in the Actions menu of audited forms.
- **Security changes are always logged**, even with no rules: users, groups, access rights, record rules, system
  parameters, scheduled actions, server actions, automations and module installs.
- **Context on each entry**: user, superuser flag, company, IP address, browser, a hash of the session, the route,
  and an origin (web, JSON-RPC, XML-RPC, JSON-2 API, cron, import, restore). Entries from one request share an id.
- **Masking**: passwords, tokens, keys and secret system parameters are stored as "changed", never as values.
- **Logins**: successful and failed logins, password or API key, 2FA in use or not. API key creation and removal are
  logged. Repeated failures for one login or from one IP raise an alert.
- **Exports and prints**: who exported which fields of how many records, in CSV or Excel; who printed which report.
- **Append-only**: entries can't be changed or deleted through Odoo, and a database trigger blocks UPDATE and DELETE
  in SQL too.
- **Hash chain**: every entry is sealed into a SHA-256 chain. **Verify Integrity** (and a daily check) finds edited,
  deleted or inserted entries and raises a critical alert.
- **Restore**: officers can put a field back to its earlier value from the change line; the restore is logged.
- **Retention and legal hold**: entries are purged after the rule's retention period into a compressed archive
  attachment, with the purge itself logged and the chain kept valid. A legal hold stops all purging.
- **Alerts**: reviewed by security officers, with to-dos and a review note.
- **SIEM forwarding**: new entries are pushed as JSON to an HTTPS endpoint with a bearer token.
- **Reports**: list, pivot and graph views; menus for all entries, exports and prints, security changes and logins.

## Access

A **Security Officer** group (implied by Settings administrators) reads the log, manages rules and reviews alerts.
Other users can't see the log. In multi-company setups, officers see their companies' entries.

## Performance

Models without a rule are not touched. Measured on Odoo 20 with 2,000 partners and a rule logging all fields:
changes +7%, CSV import +10%, bulk create plus change +12%. Entries are written with bulk COPY, and the audit
tables carry only the indexes the views use.

## Configuration

*Settings › Audit Log*: failed-login threshold and window, retention for security entries and logins, legal hold,
SIEM endpoint and token. Rules: *Audit Log › Configuration › Audit Rules*.

## In the guide

The guide walks through a real scenario in Odoo 20. Jump to:

- [What Odoo Records](https://octaverse.live/knowledge-hub/odoo-audit-log-who-changed-what#problem)
- [Setup and Rules](https://octaverse.live/knowledge-hub/odoo-audit-log-who-changed-what#setup)
- [An Alert at Midnight](https://octaverse.live/knowledge-hub/odoo-audit-log-who-changed-what#alert)
- [Following the Trail](https://octaverse.live/knowledge-hub/odoo-audit-log-who-changed-what#trail)

## FAQ

### Does Odoo 20 have an audit trail?

Odoo tracks some fields in the chatter, and Accounting has an audit trail for journal entries. This module logs old and new values on any model, plus logins, exports and prints, in a log nobody can edit.

### Can audit entries be edited or deleted?

No. Odoo refuses it, a database trigger blocks UPDATE and DELETE in SQL, and a SHA-256 hash chain reveals any entry that was changed, removed or inserted.

### Does audit logging slow Odoo down?

Only audited models are touched. Measured on Odoo 20: changes +7%, CSV import +10%, bulk create plus change +12%, with a rule logging every field.

## Requirements

- Odoo 20.0, Community or Enterprise (tested on both)
- Depends on: Settings, Discuss

## Installation

1. Clone the repository (`git clone -b 20.0 https://github.com/octaverse-live/security.git`) and add it to your addons path, or install the
   module from the [Odoo Apps store](https://apps.odoo.com/apps/modules/20.0/octaverse_audit_log).
2. Restart Odoo, turn on developer mode, then *Apps › Update Apps List*.
3. Search for **Octaverse Audit Log** and click **Activate**.

## Running the tests

```bash
odoo-bin -d <database> -i octaverse_audit_log --test-tags /octaverse_audit_log --stop-after-init
```

23 automated tests, run on Odoo 20 Community and Enterprise.

## More in this repository

- **[Octaverse Security Auditor](../octaverse_security_auditor/)**: 39 security checks, a security score, one-click fixes and a custom-code scanner for Odoo 20. Guide: [The Odoo security audit checklist](https://octaverse.live/knowledge-hub/odoo-security-audit-checklist).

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
