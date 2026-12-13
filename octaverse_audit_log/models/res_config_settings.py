import json

from odoo import fields, models


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    audit_failed_login_threshold = fields.Integer(
        "Failed logins before an alert", config_parameter="octaverse_audit.failed_login_threshold", default=5)
    audit_failed_login_minutes = fields.Integer(
        "Within (minutes)", config_parameter="octaverse_audit.failed_login_minutes", default=5)
    audit_security_retention_days = fields.Integer(
        "Keep security changes (days)", config_parameter="octaverse_audit.security_retention_days", default=0)
    audit_login_retention_days = fields.Integer(
        "Keep login history (days)", config_parameter="octaverse_audit.login_retention_days", default=365)
    audit_legal_hold = fields.Boolean("Legal hold", config_parameter="octaverse_audit.legal_hold")
    audit_siem_url = fields.Char("SIEM webhook URL", config_parameter="octaverse_audit.siem_url")
    audit_siem_token = fields.Char("SIEM token", config_parameter="octaverse_audit.siem_token")
    audit_rule_count = fields.Integer(compute="_compute_audit_status")
    audit_last_verify = fields.Char("Last verification", compute="_compute_audit_status")

    def _compute_audit_status(self):
        raw = self.env["ir.config_parameter"].sudo().get_str("octaverse_audit.last_verify")
        try:
            v = json.loads(raw) if raw else None
        except ValueError:
            v = None
        text = (self.env._("Never run") if not v else
                self.env._("%(date)s UTC: %(n)s entries, %(state)s", date=v["date"], n=v["checked"],
                           state=self.env._("intact") if v["ok"] else self.env._("%s problem(s)", v["broken_count"])))
        for s in self:
            s.audit_rule_count = self.env["audit.rule"].sudo().search_count([("active", "=", True)])
            s.audit_last_verify = text

    def action_audit_rules(self):
        return self.env["ir.actions.act_window"]._for_xml_id("octaverse_audit_log.action_audit_rule")

    def action_audit_verify(self):
        return self.env["audit.log"].action_verify_chain()
