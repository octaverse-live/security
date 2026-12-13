import json
import logging
import time
from collections import defaultdict
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.tools import format_datetime

from .security_check import CATEGORIES, CATEGORY_CAP, SEVERITIES, SEVERITY_WEIGHT, SkipCheck

_logger = logging.getLogger(__name__)

SEV_COLOR = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "info": "#64748b"}


def score_color(score):
    return "#16a34a" if score >= 80 else "#ca8a04" if score >= 50 else "#dc2626"


class SecurityScanResult(models.Model):
    """What happened to each check in a scan: passed, problems found, skipped (and why), or failed to run."""

    _name = "security.scan.result"
    _description = "Security Check Result"
    _order = "status_rank, check_code"

    scan_id = fields.Many2one("security.scan", required=True, ondelete="cascade", index=True)
    check_id = fields.Many2one("security.check", required=True, ondelete="cascade")
    check_code = fields.Char(related="check_id.code", store=True)
    check_name = fields.Char(related="check_id.name")
    category = fields.Selection(related="check_id.category", store=True)
    status = fields.Selection([("failed", "Problems Found"), ("skipped", "Not Checked"), ("error", "Error"),
                               ("passed", "Passed")], required=True)
    status_rank = fields.Integer(compute="_compute_status_rank", store=True)
    count = fields.Integer("Problems")
    note = fields.Char()

    @api.depends("status")
    def _compute_status_rank(self):
        rank = {"failed": 0, "error": 1, "skipped": 2, "passed": 3}
        for r in self:
            r.status_rank = rank.get(r.status, 9)


class SecurityScan(models.Model):
    _name = "security.scan"
    _description = "Security Scan"
    _order = "date desc, id desc"
    _rec_name = "name"

    name = fields.Char(compute="_compute_name")
    date = fields.Datetime(default=fields.Datetime.now, required=True, readonly=True)
    scan_type = fields.Selection([("config", "Configuration"), ("code", "Custom Code")], default="config",
                                 required=True, readonly=True)
    trigger = fields.Selection([("cron", "Scheduled"), ("manual", "Manual")], default="manual", readonly=True)
    user_id = fields.Many2one("res.users", "Run By", default=lambda self: self.env.user, readonly=True)
    duration = fields.Float("Duration (s)", readonly=True, digits=(16, 1))
    hosting = fields.Selection([("on_premise", "On-premise"), ("odoo_sh", "Odoo.sh")], readonly=True)
    score = fields.Integer(readonly=True, aggregator="avg")
    critical_count = fields.Integer("Critical", readonly=True)
    high_count = fields.Integer("High", readonly=True)
    medium_count = fields.Integer("Medium", readonly=True)
    low_count = fields.Integer("Low", readonly=True)
    info_count = fields.Integer("Info", readonly=True)
    open_count = fields.Integer("Open Findings", readonly=True)
    new_count = fields.Integer("New", readonly=True)
    fixed_count = fields.Integer("Fixed Since Last Scan", readonly=True)
    checks_run = fields.Integer(readonly=True)
    checks_skipped = fields.Integer(readonly=True)
    result_ids = fields.One2many("security.scan.result", "scan_id", readonly=True)
    fingerprints = fields.Text(readonly=True, help="Fingerprints found by this scan (JSON), for baseline comparison.")
    is_baseline = fields.Boolean("Is Baseline", readonly=True, index=True)
    baseline_id = fields.Many2one("security.scan", compute="_compute_baseline")
    baseline_new = fields.Integer("New vs Baseline", compute="_compute_baseline")
    baseline_resolved = fields.Integer("Resolved vs Baseline", compute="_compute_baseline")
    dashboard_html = fields.Html(compute="_compute_dashboard_html", sanitize=False)
    company_id = fields.Many2one("res.company", default=lambda self: self.env.company)

    @api.depends("date", "scan_type")
    @api.depends_context("tz", "lang")
    def _compute_name(self):
        for scan in self:
            label = _("Code Scan") if scan.scan_type == "code" else _("Security Scan")
            when = format_datetime(self.env, scan.date, dt_format="MMM d, y h:mm a") if scan.date else ""
            scan.name = f"{label}, {when}" if when else label

    # ------------------------------------------------------------------ running
    @api.model
    def _run(self, scan_type="config", trigger="manual"):
        Check = self.env["security.check"].sudo()
        Finding = self.env["security.finding"].sudo()
        start = time.monotonic()
        hosting = Check._hosting()
        previous = self.sudo().search([], limit=1)
        now = fields.Datetime.now()
        scan = self.sudo().create({"scan_type": scan_type, "trigger": trigger, "hosting": hosting, "date": now})
        evaluated, found, results = set(), set(), []
        for check in Check.search([("scan_type", "=", scan_type)]):
            status, note, items = "passed", False, []
            try:
                if hosting == "odoo_sh" and check.skip_on_odoo_sh:
                    raise SkipCheck(_("Odoo.sh manages this part of the server."))
                with self.env.cr.savepoint():
                    items = check._evaluate()
            except SkipCheck as e:
                status, note = "skipped", str(e)
            except Exception as e:  # noqa: BLE001  a broken check must not stop the scan
                _logger.exception("Security check %s failed", check.code)
                status, note = "error", str(e)[:250]
            if status in ("passed",):
                evaluated.add(check.id)
                if items:
                    status = "failed"
                    for item in items:
                        found.add(self._upsert_finding(scan, check, item, Finding, now))
            results.append({"scan_id": scan.id, "check_id": check.id, "status": status, "count": len(items),
                            "note": note})
        self.env["security.scan.result"].sudo().create(results)
        fixed = self._close_missing(scan, evaluated, found, Finding, now)
        self._reopen_expired(Finding)
        vals = self._score_values()
        vals.update({
            "duration": time.monotonic() - start, "fixed_count": fixed,
            "new_count": Finding.search_count([("first_scan_id", "=", scan.id)]),
            "checks_run": len(evaluated), "checks_skipped": len(results) - len(evaluated),
            "fingerprints": json.dumps(sorted(Finding.browse(found).mapped("fingerprint")))})
        scan.write(vals)
        scan._notify(previous)
        return scan

    @api.model
    def _upsert_finding(self, scan, check, item, Finding, now):
        key = item.get("key") or item.get("name")
        fp = Finding._fingerprint(check.code, key)
        vals = {"name": item["name"][:250], "evidence": item.get("evidence"), "res_model": item.get("res_model"),
                "res_id": item.get("res_id") or 0, "location": item.get("location"),
                "severity": item.get("severity") or check.severity, "last_scan_id": scan.id, "last_seen": now}
        finding = Finding.search([("fingerprint", "=", fp)], limit=1)
        if not finding:
            vals.update({"fingerprint": fp, "key": key, "check_id": check.id, "first_scan_id": scan.id, "first_seen": now})
            finding = Finding.create(vals)
            return finding.id
        if finding.state == "fixed":
            vals.update({"state": "open", "fix_verified": False, "fixed_date": False})
            finding.message_post(body=_("Found again by %(scan)s, so reopened.", scan=scan.name))
        finding.write(vals)
        return finding.id

    @api.model
    def _close_missing(self, scan, evaluated, found, Finding, now):
        """A finding not seen by a scan that ran its check is fixed, and a manual fix is now verified."""
        gone = Finding.search([("check_id", "in", list(evaluated)), ("id", "not in", list(found)),
                               ("state", "in", ("open", "accepted", "fixed")), ("fix_verified", "=", False)])
        for f in gone:
            was = f.state
            f.write({"state": "fixed", "fix_verified": True, "fixed_date": f.fixed_date or now})
            f.message_post(body=_("Not found by %(scan)s: fixed.", scan=scan.name) if was != "fixed"
                           else _("Fix verified by %(scan)s.", scan=scan.name))
        return len(gone)

    @api.model
    def _reopen_expired(self, Finding):
        today = fields.Date.context_today(self)
        for f in Finding.search([("state", "=", "accepted"), ("accept_until", "<", today)]):
            f.write({"state": "open"})
            f.message_post(body=_("Risk acceptance expired on %(date)s, so the finding is open again.",
                                  date=f.accept_until))

    @api.model
    def _score_values(self):
        """100 minus points for open findings. Within one check, the worst finding counts in full and each further
        one adds a quarter of its weight, up to twice the check's top weight: ten users without 2FA are one problem
        with a wide reach, not ten problems. Each category takes at most 40 points. Accepted risks count half until
        their acceptance expires; false positives and fixed findings don't count."""
        Finding = self.env["security.finding"].sudo()
        live = Finding.search([("state", "in", ("open", "accepted"))])
        per_check = defaultdict(list)
        counts = defaultdict(int)
        for f in live:
            per_check[f.check_id].append(SEVERITY_WEIGHT[f.severity] * (0.5 if f.state == "accepted" else 1))
            if f.state == "open":
                counts[f.severity] += 1
        per_cat = defaultdict(float)
        for check, weights in per_check.items():
            weights.sort(reverse=True)
            top = weights[0]
            per_cat[check.category] += min(top + 0.25 * sum(weights[1:]), 2 * top)
        lost = sum(min(v, CATEGORY_CAP) for v in per_cat.values())
        vals = {f"{s}_count": counts[s] for s, _l in SEVERITIES}
        vals.update({"score": max(0, round(100 - lost)), "open_count": sum(counts.values())})
        return vals

    def action_run_scan(self):
        scan = self._run("config", "manual")
        return scan._action_open()

    def action_run_code_scan(self):
        scan = self._run("code", "manual")
        return scan._action_open()

    def _action_open(self):
        return {"type": "ir.actions.act_window", "res_model": "security.scan", "res_id": self.id,
                "view_mode": "form", "target": "current",
                "views": [(self.env.ref("octaverse_security_auditor.security_scan_view_form").id, "form")]}

    def action_open_overview(self):
        scan = self.search([("scan_type", "=", "config")], limit=1) or self._run("config", "manual")
        return scan._action_open()

    @api.model
    def _cron_scan(self, scan_type="config"):
        self._run(scan_type, "cron")
        if scan_type == "config" and self.env["ir.config_parameter"].sudo().get_bool(
                "octaverse_security.digest_enabled"):
            self.search([("scan_type", "=", "config")], limit=1)._send_digest()

    # ------------------------------------------------------------------ baseline
    def action_set_baseline(self):
        self.ensure_one()
        self.search([("is_baseline", "=", True), ("scan_type", "=", self.scan_type)]).sudo().write(
            {"is_baseline": False})
        self.sudo().is_baseline = True

    def _compute_baseline(self):
        for scan in self:
            base = self.search([("is_baseline", "=", True), ("scan_type", "=", scan.scan_type)], limit=1)
            scan.baseline_id = base
            if base and base != scan and scan.fingerprints and base.fingerprints:
                now_fp, base_fp = set(json.loads(scan.fingerprints)), set(json.loads(base.fingerprints))
                scan.baseline_new, scan.baseline_resolved = len(now_fp - base_fp), len(base_fp - now_fp)
            else:
                scan.baseline_new = scan.baseline_resolved = 0

    # ------------------------------------------------------------------ notifications
    def _officers(self):
        group = self.env.ref("octaverse_security_auditor.group_security_auditor")
        return group.sudo().all_user_ids.filtered(lambda u: u.active and u.email and not u.share)

    def _notify(self, previous):
        """Critical findings that are new in this scan are mailed at once, whatever the digest setting."""
        self.ensure_one()
        new_critical = self.env["security.finding"].sudo().search(
            [("first_scan_id", "=", self.id), ("severity", "=", "critical"), ("state", "=", "open")])
        if new_critical and self._officers():
            tmpl = self.env.ref("octaverse_security_auditor.mail_template_critical", raise_if_not_found=False)
            if tmpl:
                tmpl.sudo().with_context(findings=new_critical).send_mail(self.id)

    def _send_digest(self):
        tmpl = self.env.ref("octaverse_security_auditor.mail_template_digest", raise_if_not_found=False)
        if tmpl and self._officers():
            tmpl.sudo().send_mail(self.id)

    def _mail_to(self):
        return ",".join(self._officers().mapped("email"))

    def action_send_digest(self):
        self._send_digest()

    # ------------------------------------------------------------------ dashboard
    def _trend(self, limit=12):
        scans = self.search([("scan_type", "=", "config"), ("date", "<=", self.date)], limit=limit)
        return list(reversed(scans))

    def _open_by_category(self):
        rows = self.env["security.finding"]._read_group(
            [("state", "=", "open")], ["category", "severity"], ["__count"])
        out = defaultdict(lambda: defaultdict(int))
        for cat, sev, n in rows:
            out[cat][sev] += n
        return out

    def _overdue_by_owner(self):
        rows = self.env["security.finding"]._read_group([("is_overdue", "=", True)], ["owner_id"], ["__count"])
        return sorted(((o.name if o else _("Unassigned"), n) for o, n in rows), key=lambda r: -r[1])

    def _dashboard_values(self):
        sc = self.score
        circ = 2 * 3.14159 * 58
        trend = self._trend()
        w, h = 1000, 90
        step = w / (len(trend) - 1) if len(trend) > 1 else 0
        points = [(round(i * step), round(h - t.score * h / 100)) for i, t in enumerate(trend)]
        by_cat = self._open_by_category()
        maxn = max([sum(v.values()) for v in by_cat.values()] or [1])
        cat_labels, sev_labels = self._labels("category"), self._labels("severity")
        cats = [{"label": cat_labels[key], "total": sum(by_cat[key].values()),
                 "segs": [{"sev": s, "n": by_cat[key][s], "color": SEV_COLOR[s],
                           "width": "%.1f%%" % (by_cat[key][s] * 100 / maxn)} for s, _l in SEVERITIES if by_cat[key][s]]}
                for key, label in CATEGORIES if sum(by_cat[key].values())]
        return {
            "scan": self, "score": sc, "color": score_color(sc),
            "verdict": _("Good") if sc >= 80 else _("Needs work") if sc >= 50 else _("At risk"),
            "dash": "%.1f %.1f" % (circ * sc / 100, circ),
            "sevs": [{"key": s, "label": sev_labels[s], "count": self[s + "_count"], "color": SEV_COLOR[s]}
                     for s, _l in SEVERITIES],
            "trend": trend, "points": points, "polyline": " ".join(f"{x},{y}" for x, y in points), "tw": w, "th": h,
            "trend_from": trend and fields.Datetime.context_timestamp(self, trend[0].date).strftime("%b %d"),
            "trend_to": trend and fields.Datetime.context_timestamp(self, trend[-1].date).strftime("%b %d"),
            "cats": cats, "overdue": self._overdue_by_owner()[:6],
            "not_checked": len(self.result_ids.filtered(lambda r: r.status in ("skipped", "error"))),
        }

    @api.depends("score", "result_ids")
    def _compute_dashboard_html(self):
        for scan in self:
            if not scan.id or scan.scan_type != "config":
                scan.dashboard_html = False
                continue
            scan.dashboard_html = self.env["ir.qweb"]._render("octaverse_security_auditor.scan_dashboard",
                                                              scan._dashboard_values())

    # ------------------------------------------------------------------ navigation and export
    def action_open_findings(self):
        return {"type": "ir.actions.act_window", "res_model": "security.finding", "name": _("Open Findings"),
                "view_mode": "list,form,pivot", "domain": [("state", "=", "open")]}

    def action_open_new(self):
        self.ensure_one()
        return {"type": "ir.actions.act_window", "res_model": "security.finding", "name": _("New in %s", self.name),
                "view_mode": "list,form", "domain": [("first_scan_id", "=", self.id)]}

    def action_export_xlsx(self):
        self.ensure_one()
        return {"type": "ir.actions.act_url", "url": f"/octaverse_security/xlsx/{self.id}", "target": "self"}

    def _labels(self, field):
        """Translated selection labels of security.check fields."""
        return dict(self.env["security.check"]._fields[field]._description_selection(self.env))

    def _category_label(self, key):
        return self._labels("category").get(key, key)

    def _report_categories(self, findings):
        """Categories present in these findings, in the library's order."""
        present = set(findings.mapped("category"))
        return [key for key, _l in CATEGORIES if key in present]

    def _report_findings(self, states=("open", "accepted")):
        return self.env["security.finding"].search([("state", "in", list(states))])
