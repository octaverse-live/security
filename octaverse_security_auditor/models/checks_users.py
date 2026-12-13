from datetime import timedelta

from odoo import _, fields, models

from .security_check import SkipCheck


def _days(dt, now):
    return (now - dt).days if dt else None


class SecurityCheck(models.Model):
    _inherit = "security.check"

    # ------------------------------------------------------------------ helpers
    def _internal_users(self):
        """Active internal users, without the superuser (__system__), which can't log in."""
        return self.env["res.users"].with_context(active_test=True).search(
            [("share", "=", False), ("id", "!=", 1)])

    def _admins(self):
        return self.env.ref("base.group_system").all_user_ids.filtered(lambda u: u.active and u.id != 1)

    def _module_installed(self, name):
        return bool(self.env["ir.module.module"].search_count([("name", "=", name), ("state", "=", "installed")]))

    # ------------------------------------------------------------------ USR-001 guessable passwords
    def _check_usr_001(self):
        """Administrators, and the classic 'admin' and 'demo' logins, are tried against their own login and the
        usual defaults. Each attempt costs one password hash, so only these users are tried."""
        users = self._admins() | self.env["res.users"].search([("login", "in", ("admin", "demo"))])
        if not users:
            return []
        self.env.cr.execute("SELECT id, login, password FROM res_users WHERE id = ANY(%s) AND password IS NOT NULL",
                            [users.ids])
        rows = self.env.cr.fetchall()  # fetch before anything else uses the cursor
        ctx = self.env["res.users"]._crypt_context()
        out = []
        for uid, login, hashed in rows:
            for guess, why in ((login, _("is the same as the login")), ("admin", _("is a common default")),
                               ("demo", _("is a common default"))):
                try:
                    hit = ctx.verify(guess, hashed)
                except ValueError:
                    hit = False
                if hit:
                    user = self.env["res.users"].browse(uid)
                    out.append({"key": f"user:{uid}", "res_model": "res.users", "res_id": uid,
                                "name": _("%(user)s (%(login)s) has a guessable password", user=user.name, login=login),
                                "evidence": _("The password of login '%(login)s' %(why)s. The password itself is not "
                                              "stored in this finding.", login=login, why=why)})
                    break
        return out

    # ------------------------------------------------------------------ USR-002 2FA
    def _check_usr_002(self):
        if "totp_secret" not in self.env["res.users"]._fields:
            return [{"key": "module", "name": _("Two-factor authentication isn't installed"),
                     "evidence": _("The auth_totp module is not installed, so no user can use 2FA.")}]
        policy = self.env["ir.config_parameter"].get_str("auth_totp.policy")
        if policy in ("employee_required", "all_required"):
            return []  # users without 2FA must set it up at their next login
        users = self._internal_users()
        self.env.cr.execute("SELECT id FROM res_users WHERE id = ANY(%s) AND (totp_secret IS NULL OR totp_secret = '')",
                            [users.ids])
        without = self.env["res.users"].browse([r[0] for r in self.env.cr.fetchall()])
        admins = self._admins()
        return [{"key": f"user:{u.id}", "res_model": "res.users", "res_id": u.id,
                 "severity": "high" if u in admins else "medium",
                 "name": _("%(user)s logs in without 2FA", user=u.name),
                 "evidence": _("%(user)s (%(login)s) has no authenticator app set up%(admin)s. 2FA is not enforced "
                               "for internal users.", user=u.name, login=u.login,
                               admin=_(" and has Settings rights") if u in admins else "")} for u in without]

    def _fix_available_usr_002(self):
        return self._module_installed("auth_totp_mail")

    def _fix_usr_002(self, findings):
        self.env["ir.config_parameter"].set_str("auth_totp.policy", "employee_required")
        return _("2FA is now required for all internal users at their next login.")

    # ------------------------------------------------------------------ USR-003 stale users
    def _stale_users(self, days):
        now = fields.Datetime.now()
        limit = now - timedelta(days=days)
        users = self._internal_users().filtered(lambda u: u.create_date and u.create_date < limit)
        if not users:
            return [], now
        self.env.cr.execute("SELECT create_uid, max(create_date) FROM res_users_log WHERE create_uid = ANY(%s) "
                            "GROUP BY create_uid", [users.ids])
        last = dict(self.env.cr.fetchall())
        return [(u, last.get(u.id)) for u in users if not last.get(u.id) or last[u.id] < limit], now

    def _check_usr_003(self):
        days = self.threshold or 90
        stale, now = self._stale_users(days)
        out = []
        for u, last in stale:
            seen = (_("last login %(date)s, %(n)s days ago", date=fields.Date.to_string(last), n=_days(last, now))
                    if last else _("never logged in; created %(date)s", date=fields.Date.to_string(u.create_date)))
            out.append({"key": f"user:{u.id}", "res_model": "res.users", "res_id": u.id,
                        "name": _("%(user)s hasn't logged in for %(n)s+ days", user=u.name, n=days),
                        "evidence": _("%(user)s (%(login)s) is active but %(seen)s.", user=u.name, login=u.login,
                                      seen=seen)})
        return out

    def _fix_usr_003(self, findings):
        users = self.env["res.users"].browse(findings.mapped("res_id")).exists() - self.env.user
        users.write({"active": False})
        return _("%(n)s user(s) archived: %(names)s.", n=len(users), names=", ".join(users.mapped("name")))

    # ------------------------------------------------------------------ USR-004 API keys
    def _check_usr_004(self):
        days = self.threshold or 180
        now = fields.Datetime.now()
        self.env.cr.execute("SELECT k.id, k.name, k.create_date, k.expiration_date, k.user_id FROM res_users_apikeys k "
                            "JOIN res_users u ON u.id = k.user_id WHERE u.active")
        out = []
        for kid, name, created, expires, uid in self.env.cr.fetchall():
            user = self.env["res.users"].browse(uid)
            age = _days(created, now)
            if age is not None and age > days:
                out.append({"key": f"apikey:{kid}", "res_model": "res.users", "res_id": uid, "severity": "medium",
                            "name": _("API key '%(name)s' of %(user)s is %(n)s days old", name=name, user=user.name,
                                      n=age),
                            "evidence": _("Created %(date)s%(exp)s. Old keys are often forgotten in scripts and "
                                          "integrations.", date=fields.Date.to_string(created),
                                          exp=_(", never expires") if not expires else "")})
            elif not expires:
                out.append({"key": f"apikey:{kid}", "res_model": "res.users", "res_id": uid, "severity": "low",
                            "name": _("API key '%(name)s' of %(user)s never expires", name=name, user=user.name),
                            "evidence": _("Created %(date)s with no expiration date.",
                                          date=fields.Date.to_string(created))})
        return out

    def _fix_usr_004(self, findings):
        ids = [int(k.split(":")[1]) for k in findings.mapped("key") if k and k.startswith("apikey:")]
        keys = self.env["res.users.apikeys"].browse(ids).exists()
        names = keys.mapped("name")
        keys.sudo()._remove()
        return _("%(n)s API key(s) revoked: %(names)s.", n=len(names), names=", ".join(names))

    # ------------------------------------------------------------------ USR-005 password length
    def _check_usr_005(self):
        need = self.threshold or 12
        if not self._module_installed("auth_password_policy"):
            return [{"key": "module", "name": _("No minimum password length is enforced"),
                     "evidence": _("The auth_password_policy module is not installed, so any password is accepted.")}]
        length = self.env["ir.config_parameter"].get_int("auth_password_policy.minlength") or 0
        if length < need:
            return [{"key": "minlength", "name": _("Minimum password length is %(n)s", n=length),
                     "evidence": _("Settings › Permissions › Password Policy: minimum length %(n)s. "
                                   "Recommended: %(need)s or more.", n=length, need=need)}]
        return []

    def _fix_available_usr_005(self):
        return self._module_installed("auth_password_policy")

    def _fix_usr_005(self, findings):
        need = self.threshold or 12
        self.env["ir.config_parameter"].set_int("auth_password_policy.minlength", need)
        return _("Minimum password length set to %(n)s. It applies to new and changed passwords.", n=need)

    # ------------------------------------------------------------------ USR-006 'admin' login
    def _check_usr_006(self):
        users = self.env["res.users"].search([("login", "=", "admin")])
        return [{"key": f"user:{u.id}", "res_model": "res.users", "res_id": u.id,
                 "name": _("The login 'admin' is still in use"),
                 "evidence": _("%(user)s logs in as 'admin', the first login anyone tries.", user=u.name)}
                for u in users]

    # ------------------------------------------------------------------ PRV-001 too many admins
    def _check_prv_001(self):
        limit = self.threshold or 3
        admins = self._admins().filtered(lambda u: not u.share)
        if len(admins) > limit:
            return [{"key": "count", "name": _("%(n)s users have Settings rights", n=len(admins)),
                     "evidence": _("Limit: %(limit)s. Users: %(names)s.", limit=limit,
                                   names=", ".join(admins.mapped("name")))}]
        return []

    # ------------------------------------------------------------------ PRV-002 export permission
    def _check_prv_002(self):
        """Odoo 20 makes exporting data a permission of its own (Export: Allowed). Administrators have it; anyone
        else who has it can download any list they can see, as a spreadsheet."""
        group = self.env.ref("base.group_allow_export", raise_if_not_found=False)
        if not group:
            raise SkipCheck(_("This version has no separate export permission."))
        admins = self._admins()
        users = group.all_user_ids.filtered(lambda u: u.active and not u.share and u.id != 1 and u not in admins)
        return [{"key": f"user:{u.id}", "res_model": "res.users", "res_id": u.id,
                 "name": _("%(user)s can export data", user=u.name),
                 "evidence": _("%(user)s is not an administrator but has Export: Allowed, so can download every "
                               "list they can see (contacts, bank accounts, prices) as a spreadsheet.", user=u.name)}
                for u in users]

    # ------------------------------------------------------------------ PRV-003 portal users with internal groups
    def _check_prv_003(self):
        allowed = self.env["res.groups"]
        for xid in ("base.group_portal", "base.group_public"):
            g = self.env.ref(xid, raise_if_not_found=False)
            if g:
                allowed |= g | g.all_implied_ids
        out = []
        for u in self.env["res.users"].search([("share", "=", True)]):
            extra = u.group_ids - allowed
            if extra:
                out.append({"key": f"user:{u.id}", "res_model": "res.users", "res_id": u.id,
                            "name": _("Portal user %(user)s has internal groups", user=u.name),
                            "evidence": _("Groups beyond portal access: %(groups)s.",
                                          groups=", ".join(extra.mapped("full_name")))})
        return out

    # ------------------------------------------------------------------ PRV-004 all companies
    def _check_prv_004(self):
        companies = self.env["res.company"].search([])
        if len(companies) < 2:
            raise SkipCheck(_("Only one company."))
        admins = self._admins()
        users = self._internal_users().filtered(lambda u: u not in admins and set(u.company_ids.ids) >= set(companies.ids))
        return [{"key": f"user:{u.id}", "res_model": "res.users", "res_id": u.id,
                 "name": _("%(user)s can access all %(n)s companies", user=u.name, n=len(companies)),
                 "evidence": _("%(user)s is not an administrator but is allowed in every company.", user=u.name)}
                for u in users]
