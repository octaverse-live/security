# Free Odoo 20 Security Apps: Audit Log and Security Auditor

Free, open-source Odoo 20 modules by [Octaverse](https://octaverse.live) for Community and Enterprise:
a tamper-evident audit log and a security auditor with 39 checks. Each app comes with a step-by-step guide, a video walkthrough and a free Excel worksheet on the
[Octaverse knowledge hub](https://octaverse.live/knowledge-hub/).

| App | Technical name | What it does | Step-by-step guide |
| --- | --- | --- | --- |
| [Octaverse Audit Log](octaverse_audit_log/) | `octaverse_audit_log` | A tamper-evident audit trail for Odoo 20: who changed, exported, printed or opened what, and when. | [The Odoo 20 audit log: who changed what, and when](https://octaverse.live/knowledge-hub/odoo-audit-log-who-changed-what) |
| [Octaverse Security Auditor](octaverse_security_auditor/) | `octaverse_security_auditor` | 39 security checks, a security score, one-click fixes and a custom-code scanner for Odoo 20. | [The Odoo security audit checklist](https://octaverse.live/knowledge-hub/odoo-security-audit-checklist) |

The apps are independent: install one or both.

## What each app does

### Odoo Audit Log: Track Who Changed What, and When, in Odoo 20

See who changed what, and when, in any Odoo model, in a tamper-evident log that nobody can edit.

### Odoo Security Scanner: 39 Security Checks, a Security Score and One-Click Fixes for Odoo 20

Find the security gaps in your Odoo database before attackers do. 39 checks across users, rights, server settings, data exposure, automation, modules, audit coverage and custom code, one security score, one-click fixes, and findings tracked to an owner.

## Installation

1. Clone the `20.0` branch and add the repository folder to your `addons_path`:
   ```bash
   git clone -b 20.0 https://github.com/octaverse-live/security.git
   ```
2. Restart Odoo, turn on developer mode, then *Apps › Update Apps List*.
3. Install the apps you want. Each app's README explains the setup.

## Running the tests

```bash
odoo-bin -d <database> -i <module> --test-tags /<module> --stop-after-init
```

## Other free Odoo 20 apps by Octaverse

- [Sales and credit apps for Odoo 20](https://github.com/octaverse-live/sales): credit limits, credit holds, late-payment interest, card surcharges and quote conversion tracking.
- [Purchasing apps for Odoo 20](https://github.com/octaverse-live/purchase): competitive RFQs with bid comparison, and vendor bills recorded before the goods arrive.
- [Approvals and payment controls apps for Odoo 20](https://github.com/octaverse-live/approvals): multi-level approval workflows and vendor bank account change control.
- [Shipping and inventory apps for Odoo 20](https://github.com/octaverse-live/shipping): carrier rate shopping, EasyPost, dual units and offcuts, and multi-warehouse sourcing.

## Support

Open an issue in this repository or write to [support@octaverse.live](mailto:support@octaverse.live).

## License

LGPL-3.
