import hashlib

from odoo import _, api, fields, models
from odoo.exceptions import UserError

from .security_check import CATEGORIES, SEVERITIES

STATES = [("open", "Open"), ("accepted", "Accepted Risk"), ("fixed", "Fixed"), ("false_positive", "False Positive")]


class SecurityFinding(models.Model):
    """One problem, kept across scans by its fingerprint (check + key), so owner, decisions and history persist."""

    _name = "security.finding"
    _description = "Security Finding"
    _inherit = ["mail.thread", "mail.activity.mixin"]
    _order = "severity_rank, check_code, id"

    name = fields.Char(required=True, readonly=True)
    fingerprint = fields.Char(required=True, readonly=True, index=True, copy=False)
    key = fields.Char(readonly=True, help="What the check found, as the check identifies it (user:7, apikey:3...).")
    check_id = fields.Many2one("security.check", required=True, readonly=True, ondelete="cascade", index=True)
    check_code = fields.Char(related="check_id.code", store=True)
    category = fields.Selection(related="check_id.category", store=True)
    severity = fields.Selection(SEVERITIES, required=True, readonly=True, tracking=True)
    severity_rank = fields.Integer(compute="_compute_severity_rank", store=True)
    state = fields.Selection(STATES, "Status", default="open", required=True, readonly=True, tracking=True, index=True)
    evidence = fields.Text(readonly=True)
    remediation = fields.Text(related="check_id.remediation")
    res_model = fields.Char("Model", readonly=True)
    res_id = fields.Integer("Record ID", readonly=True)
    record_ref = fields.Reference(selection="_selection_record_ref", string="Record", compute="_compute_record_ref")
    location = fields.Char(readonly=True, help="File and line, for code findings.")
    first_scan_id = fields.Many2one("security.scan", readonly=True, ondelete="set null")
    last_scan_id = fields.Many2one("security.scan", readonly=True, ondelete="set null")
    first_seen = fields.Datetime(readonly=True)
    found_date = fields.Date("Found", compute="_compute_found_date", store=True)
    last_seen = fields.Datetime(readonly=True)
    owner_id = fields.Many2one("res.users", tracking=True, domain=[("share", "=", False)])
    due_date = fields.Date(tracking=True)
    is_overdue = fields.Boolean(compute="_compute_is_overdue", search="_search_is_overdue")
    fixed_date = fields.Datetime(readonly=True)
    fix_verified = fields.Boolean("Verified by Scan", readonly=True,
                                  help="Set when a later scan no longer finds the problem.")
    accept_reason = fields.Text("Reason for Accepting", readonly=True, tracking=True)
    accept_approver_id = fields.Many2one("res.users", "Approved By", readonly=True, tracking=True)
    accept_until = fields.Date("Accepted Until", readonly=True, tracking=True)
    fp_reason = fields.Text("Why It's a False Positive", readonly=True, tracking=True)
    can_fix = fields.Boolean(related="check_id.can_fix")
    fix_label = fields.Char(related="check_id.fix_label")
    company_id = fields.Many2one("res.company", default=lambda self: self.env.company)

    _fingerprint_unique = models.Constraint("unique(fingerprint)", "A finding with this fingerprint already exists.")

    @staticmethod
    def _fingerprint(code, key):
        return hashlib.sha1(f"{code}|{key}".encode()).hexdigest()

    @api.model
    def _selection_record_ref(self):
        return [(m.model, m.name) for m in self.env["ir.model"].sudo().search([])]

    @api.depends("severity")
    def _compute_severity_rank(self):
        order = {s: i for i, (s, _l) in enumerate(SEVERITIES)}
        for f in self:
            f.severity_rank = order.get(f.severity, 9)

    @api.depends("res_model", "res_id")
    def _compute_record_ref(self):
        for f in self:
            ref = False
            if f.res_model in self.env and f.res_id:
                rec = self.env[f.res_model].sudo().browse(f.res_id).exists()
                ref = f"{f.res_model},{f.res_id}" if rec else False
            f.record_ref = ref

    @api.depends("first_seen")
    def _compute_found_date(self):
        for f in self:
            f.found_date = fields.Date.context_today(f, f.first_seen) if f.first_seen else False

    def _compute_is_overdue(self):
        today = fields.Date.context_today(self)
        for f in self:
            f.is_overdue = f.state == "open" and bool(f.due_date) and f.due_date < today

    def _search_is_overdue(self, operator, value):
        dom = [("state", "=", "open"), ("due_date", "<", fields.Date.context_today(self))]
        return dom if (operator in ("=", "in") and value) else ["!", "&"] + dom

    # ------------------------------------------------------------------ actions
    def action_fix(self):
        """One-click fix, grouped by check. Each fix only touches the records its findings name."""
        for check in self.check_id:
            todo = self.filtered(lambda f: f.check_id == check and f.state in ("open", "accepted"))
            if not todo:
                continue
            summary = check._fix(todo) or _("Fixed.")
            now = fields.Datetime.now()
            for f in todo:
                f.write({"state": "fixed", "fixed_date": now, "fix_verified": False})
                f.message_post(body=_("One-click fix applied by %(user)s: %(summary)s The next scan verifies it.",
                                      user=self.env.user.name, summary=summary))
        return {"type": "ir.actions.client", "tag": "display_notification", "params": {
            "type": "success", "title": _("Fix applied"),
            "message": _("The next scan verifies the fix."), "next": {"type": "ir.actions.act_window_close"}}}

    def action_mark_fixed(self):
        now = fields.Datetime.now()
        for f in self.filtered(lambda f: f.state in ("open", "accepted")):
            f.write({"state": "fixed", "fixed_date": now, "fix_verified": False})
            f.message_post(body=_("Marked as fixed by %(user)s. The next scan verifies it.", user=self.env.user.name))

    def action_reopen(self):
        for f in self.filtered(lambda f: f.state != "open"):
            f.write({"state": "open", "fix_verified": False, "accept_until": False})
            f.message_post(body=_("Reopened by %(user)s.", user=self.env.user.name))

    def action_fix_confirm(self):
        return self._open_decision("fix")

    def _open_decision(self, mode):
        if not self:
            raise UserError(_("Select at least one finding."))
        return {"type": "ir.actions.act_window", "res_model": "security.finding.decision", "view_mode": "form",
                "target": "new",
                "name": {"accept": _("Accept Risk"), "false_positive": _("False Positive"), "fix": _("Apply Fix")}[mode],
                "context": {"default_mode": mode, "default_finding_ids": self.ids}}

    def action_accept_risk(self):
        return self._open_decision("accept")

    def action_false_positive(self):
        return self._open_decision("false_positive")

    def action_open_record(self):
        self.ensure_one()
        if not self.record_ref:
            raise UserError(_("This finding isn't about a single record."))
        return {"type": "ir.actions.act_window", "res_model": self.res_model, "res_id": self.res_id,
                "view_mode": "form", "target": "current"}
