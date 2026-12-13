from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import UserError


class SecurityFindingDecision(models.TransientModel):
    """Accept a risk (reason, approver and expiry required) or flag a false positive (reason required)."""

    _name = "security.finding.decision"
    _description = "Security Finding Decision"

    mode = fields.Selection([("accept", "Accept Risk"), ("false_positive", "False Positive"), ("fix", "Apply Fix")],
                            required=True)
    finding_ids = fields.Many2many("security.finding", required=True)
    reason = fields.Text()
    fix_summary = fields.Text(compute="_compute_fix_summary")
    approver_id = fields.Many2one("res.users", "Approved By", default=lambda self: self.env.user,
                                  domain=lambda self: [("all_group_ids", "in", self.env.ref(
                                      "octaverse_security_auditor.group_security_auditor").id)])
    until = fields.Date("Accept Until", default=lambda self: fields.Date.context_today(self) + timedelta(days=90))

    @api.depends("finding_ids", "mode")
    def _compute_fix_summary(self):
        for w in self:
            todo = w.finding_ids.filtered(lambda f: f.can_fix and f.state in ("open", "accepted"))
            lines = []
            for check in todo.check_id:
                mine = todo.filtered(lambda f: f.check_id == check)
                lines.append(f"{check.code} · {check.fix_label}: " + "; ".join(mine.mapped("name")))
            w.fix_summary = "\n".join(lines) or _("None of the selected findings has a one-click fix.")

    @api.constrains("mode", "until", "approver_id", "reason")
    def _check_accept(self):
        for w in self.filtered(lambda w: w.mode in ("accept", "false_positive") and not (w.reason or "").strip()):
            raise UserError(_("Give a reason."))
        for w in self.filtered(lambda w: w.mode == "accept"):
            if not w.until or not w.approver_id:
                raise UserError(_("Accepting a risk needs an approver and an expiry date."))
            if w.until <= fields.Date.context_today(self):
                raise UserError(_("The expiry date must be in the future."))
            if w.until > fields.Date.context_today(self) + timedelta(days=366):
                raise UserError(_("Accept a risk for one year at most, then review it again."))

    def action_confirm(self):
        self.ensure_one()
        if self.mode == "fix":
            todo = self.finding_ids.filtered(lambda f: f.can_fix and f.state in ("open", "accepted"))
            if not todo:
                raise UserError(self.fix_summary)
            return todo.action_fix()
        for f in self.finding_ids.filtered(lambda f: f.state != "fixed"):
            if self.mode == "accept":
                f.write({"state": "accepted", "accept_reason": self.reason, "accept_approver_id": self.approver_id.id,
                         "accept_until": self.until})
                f.message_post(body=_("Risk accepted until %(date)s, approved by %(user)s: %(reason)s",
                                      date=self.until, user=self.approver_id.name, reason=self.reason))
            else:
                f.write({"state": "false_positive", "fp_reason": self.reason})
                f.message_post(body=_("Flagged as a false positive by %(user)s: %(reason)s",
                                      user=self.env.user.name, reason=self.reason))
        return {"type": "ir.actions.act_window_close"}
