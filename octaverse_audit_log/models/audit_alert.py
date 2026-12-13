from datetime import timedelta

from odoo import _, api, fields, models


class AuditAlert(models.Model):
    _name = "audit.alert"
    _description = "Security Alert"
    _inherit = ["mail.thread", "mail.activity.mixin"]
    _order = "id desc"

    name = fields.Char(required=True, readonly=True)
    key = fields.Char(readonly=True, index=True)
    severity = fields.Selection([("critical", "Critical"), ("high", "High"), ("medium", "Medium")], readonly=True)
    description = fields.Text(readonly=True)
    state = fields.Selection([("new", "New"), ("done", "Reviewed")], default="new", tracking=True)
    date = fields.Datetime(default=fields.Datetime.now, readonly=True)
    reviewed_by_id = fields.Many2one("res.users", readonly=True)
    review_note = fields.Text("Review Note", tracking=True)

    @api.model
    def _raise_alert(self, key, severity, name, description, within_minutes=None):
        """Create an alert and to-dos for Security Officers, unless the same alert is already open."""
        domain = [("key", "=", key), ("state", "=", "new")]
        if within_minutes:
            domain.append(("date", ">=", fields.Datetime.now() - timedelta(minutes=within_minutes)))
        if self.sudo().search_count(domain):
            return self.browse()
        alert = self.sudo().create({"key": key, "severity": severity, "name": name, "description": description})
        officers = self.env.ref("octaverse_audit_log.group_security_officer").sudo().all_user_ids.filtered(
            lambda u: not u.share and u.active)
        todo = self.env.ref("mail.mail_activity_data_todo")
        for user in officers[:20]:
            alert.activity_schedule(activity_type_id=todo.id, summary=name, note=description, user_id=user.id)
        return alert

    def action_mark_reviewed(self):
        self.write({"state": "done", "reviewed_by_id": self.env.uid})
        self.activity_ids.action_feedback(feedback=_("Reviewed"))
