from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import AccessError

from .audit_log import install_guard


class AuditLogin(models.Model):
    _name = "audit.login"
    _description = "Login History"
    _order = "id desc"
    _rec_name = "login"

    date = fields.Datetime(required=True, readonly=True, index=True, default=fields.Datetime.now)
    user_id = fields.Many2one("res.users", "User", readonly=True, index=True, ondelete="restrict")
    login = fields.Char(readonly=True, index=True)
    result = fields.Selection([("success", "Success"), ("failed", "Failed")], readonly=True, index=True)
    method = fields.Selection([("password", "Password"), ("api_key", "API Key")], readonly=True, default="password")
    mfa = fields.Boolean("2FA", readonly=True, help="The user has two-factor authentication enabled.")
    ip = fields.Char("IP Address", readonly=True, index=True)
    user_agent = fields.Char(readonly=True)
    key_name = fields.Char("API Key", readonly=True)

    def init(self):
        install_guard(self.env.cr, self._table)

    @api.model_create_multi
    def create(self, vals_list):
        if not self.env.context.get("audit_internal"):
            raise AccessError(_("Login history is written by the system only."))
        return super().create(vals_list)

    def write(self, vals):
        raise AccessError(_("Login history can't be modified."))

    def unlink(self):
        raise AccessError(_("Login history can't be deleted."))

    @api.model
    def _record(self, login, result, user=None, method="password", key_name=False):
        info = self.env["audit.log"]._request_info()
        mfa = False
        if user and "totp_secret" in user._fields:  # auth_totp installed
            self.env.cr.execute("SELECT COALESCE(totp_secret, '') != '' FROM res_users WHERE id = %s", (user.id,))
            row = self.env.cr.fetchone()
            mfa = bool(row and row[0])
        rec = self.sudo().with_context(audit_internal=True).create({
            "login": login, "result": result, "user_id": user.id if user else False, "method": method, "mfa": mfa,
            "ip": info["ip"], "user_agent": info["user_agent"], "key_name": key_name})
        if result == "failed":
            self._check_failed_logins(login, info["ip"])
        return rec

    @api.model
    def _check_failed_logins(self, login, ip):
        ICP = self.env["ir.config_parameter"].sudo()
        threshold = ICP.get_int("octaverse_audit.failed_login_threshold", 5)
        minutes = ICP.get_int("octaverse_audit.failed_login_minutes", 5)
        if threshold <= 0:
            return
        since = fields.Datetime.now() - timedelta(minutes=minutes)
        for key, domain, label in (("login", [("login", "=", login)], _("login %s", login)),
                                   ("ip", [("ip", "=", ip)], _("IP address %s", ip))):
            if key == "ip" and not ip:
                continue
            count = self.sudo().search_count(domain + [("result", "=", "failed"), ("date", ">=", since)])
            if count >= threshold:
                self.env["audit.alert"]._raise_alert(
                    f"failed_login:{key}:{login if key == 'login' else ip}", "high",
                    _("%(n)s failed logins for %(who)s", n=count, who=label),
                    _("%(n)s failed login attempts for %(who)s in the last %(m)s minutes. Check whether it was the "
                      "user, and block the IP address at the firewall if not.", n=count, who=label, m=minutes),
                    within_minutes=minutes)
