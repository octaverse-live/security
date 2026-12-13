import logging

from odoo import api, models
from odoo.exceptions import AccessDenied

_logger = logging.getLogger(__name__)


class ResUsers(models.Model):
    _inherit = "res.users"

    def _login(self, credential, user_agent_env):
        login = credential.get("login")
        try:
            auth_info = super()._login(credential, user_agent_env)
        except AccessDenied:
            self._audit_login_record(login, "failed")
            raise
        uid = auth_info.get("uid") if isinstance(auth_info, dict) else None
        self._audit_login_record(login, "success", uid)
        return auth_info

    @api.model
    def _audit_login_record(self, login, result, uid=None):
        """Login history in its own transaction, so failed attempts are kept although the login is refused."""
        if "audit.login" not in self.env:
            return
        try:
            with self.env.registry.cursor() as cr:
                env = self.env(cr=cr, su=True)
                user = env["res.users"].browse(uid) if uid else env["res.users"].with_context(active_test=False).search(
                    env["res.users"]._get_login_domain(login), limit=1)
                env["audit.login"]._record(login, result, user or None)
        except Exception:  # never block a login because of the audit trail
            _logger.exception("Could not record the login of %s", login)


class ResUsersApikeys(models.Model):
    _inherit = "res.users.apikeys"

    def _generate(self, scope, name, expiration_date, readonly=False):
        key = super()._generate(scope, name, expiration_date, readonly=readonly)
        user = self.env.user
        self.env["audit.log"]._log([{
            "model": "res.users.apikeys", "res_id": user.id, "res_name": f"{user.name}: {name}",
            "operation": "create", "details": self.env._("API key created for %(user)s: %(name)s (scope %(scope)s, "
                                                         "expires %(exp)s)", user=user.login, name=name,
                                                         scope=scope or "all", exp=expiration_date or "never")}])
        return key

    def _remove(self):
        entries = [{"model": "res.users.apikeys", "res_id": k.user_id.id, "res_name": f"{k.user_id.name}: {k.name}",
                    "operation": "unlink", "details": self.env._("API key removed: %(name)s (owner %(user)s)",
                                                                 name=k.name, user=k.user_id.login)}
                   for k in self.sudo()]
        res = super()._remove()
        self.env["audit.log"]._log(entries)
        return res

    def _check_credentials(self, *, scope, key):
        uid = super()._check_credentials(scope=scope, key=key)
        if uid:
            # one entry per user per hour is enough to know a key is in use
            from datetime import timedelta
            from odoo import fields
            recent = self.env["audit.login"].sudo().search_count([
                ("user_id", "=", uid), ("method", "=", "api_key"),
                ("date", ">=", fields.Datetime.now() - timedelta(hours=1))])
            if not recent:
                user = self.env["res.users"].sudo().browse(uid)
                self.env["audit.login"]._record(user.login, "success", user, method="api_key")
        return uid
