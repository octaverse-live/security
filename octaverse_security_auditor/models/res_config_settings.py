from odoo import fields, models
from odoo.tools import format_datetime


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    security_digest_enabled = fields.Boolean("Weekly email digest", config_parameter="octaverse_security.digest_enabled")
    security_status = fields.Char("Last scan", compute="_compute_security_status")

    def _compute_security_status(self):
        scan = self.env["security.scan"].sudo().search([("scan_type", "=", "config")], limit=1)
        for s in self:
            s.security_status = (self.env._("Score %(score)s/100 at the scan of %(date)s", score=scan.score,
                                            date=format_datetime(self.env, scan.date, dt_format="MMM d, y h:mm a"))
                                 if scan else self.env._("No scan yet"))

    def action_security_overview(self):
        return self.env["security.scan"].action_open_overview()

    def action_security_checks(self):
        return self.env.ref("octaverse_security_auditor.action_security_check").read()[0]
