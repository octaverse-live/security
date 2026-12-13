import json
import os
from datetime import timedelta
from urllib.parse import urlparse

from odoo import _, fields, models
from odoo.http import request
from odoo.tools import config
from odoo.tools.config import crypt_context

from .security_check import SkipCheck

LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "0.0.0.0")
PUBLIC_ATTACHMENT_OK = ("ir.ui.view", "ir.ui.menu", "res.company", "product.template", "product.product",
                        "product.image", "res.lang", "theme.ir.ui.view", "slide.slide", "slide.channel",
                        "event.event", "blog.post", "hr.job", "website", "mail.template")
AUDIT_MODELS = ("res.partner.bank", "account.move", "account.payment", "hr.employee", "hr.version")


class SecurityCheck(models.Model):
    _inherit = "security.check"

    def _group(self, xid):
        return self.env.ref(xid, raise_if_not_found=False)

    # ------------------------------------------------------------------ ACC-001 models without access rights
    def _check_acc_001(self):
        self.env.cr.execute("SELECT DISTINCT model_id FROM ir_access WHERE active")
        covered = {r[0] for r in self.env.cr.fetchall()}
        out = []
        for m in self.env["ir.model"].search([("transient", "=", False)]):
            Model = self.env.registry.get(m.model)
            if Model is None or Model._abstract or not Model._auto or m.id in covered:
                continue
            mods = [x.strip() for x in (m.modules or "").split(",") if x.strip()]
            if mods and not any(self._is_custom(x) for x in mods):
                continue
            out.append({"key": f"model:{m.model}", "res_model": "ir.model", "res_id": m.id,
                        "name": _("Model %(model)s has no access rights", model=m.model),
                        "evidence": _("No access line for %(model)s (module %(mods)s). Only code running as "
                                      "superuser can use it, which usually means a sudo() somewhere it shouldn't be.",
                                      model=m.model, mods=", ".join(mods) or _("none"))})
        return out

    # ------------------------------------------------------------------ ACC-002 portal / public may write or delete
    def _risky_accesses(self):
        groups = [g.id for g in (self._group("base.group_portal"), self._group("base.group_public")) if g]
        lines = self.env["ir.access"].search([("active", "=", True), ("group_id", "in", groups)])
        mods = self._xmlid_modules("ir.access", lines.ids)
        return lines.filtered(lambda a: self._is_custom(mods.get(a.id))), mods

    def _check_acc_002(self):
        lines, mods = self._risky_accesses()
        out = []
        for a in lines.filtered(lambda a: "u" in a.operation or "d" in a.operation):
            ops = ", ".join(n for k, n in (("u", _("update")), ("d", _("delete"))) if k in a.operation)
            out.append({"key": f"access:{a.id}", "res_model": "ir.access", "res_id": a.id,
                        "severity": "medium" if a.domain and a.domain.strip() not in ("[]", "") else "high",
                        "name": _("%(group)s can %(ops)s %(model)s", group=a.group_id.name, ops=ops,
                                  model=a.model_id.model),
                        "evidence": _("Access '%(name)s' (%(mod)s) gives %(group)s '%(op)s' on %(model)s, domain: "
                                      "%(dom)s.", name=a.name, mod=mods.get(a.id) or _("created in the interface"),
                                      group=a.group_id.name, op=a.operation, model=a.model_id.model,
                                      dom=a.domain or _("none (all records)"))})
        return out

    # ------------------------------------------------------------------ ACC-003 disabled global restrictions
    def _check_acc_003(self):
        lines = self.env["ir.access"].with_context(active_test=False).search(
            [("active", "=", False), ("group_id", "=", False)])
        return [{"key": f"access:{a.id}", "res_model": "ir.access", "res_id": a.id,
                 "name": _("Record rule '%(name)s' on %(model)s is disabled", name=a.name, model=a.model_id.model),
                 "evidence": _("A rule that applies to everyone (domain %(dom)s) is archived, so every user with "
                               "access to %(model)s sees all its records.", dom=a.domain, model=a.model_id.model)}
                for a in lines]

    # ------------------------------------------------------------------ ACC-004 portal reads everything
    def _check_acc_004(self):
        lines, mods = self._risky_accesses()
        always = ("", "[]", "[(1, '=', 1)]", "[(1,'=',1)]")
        return [{"key": f"access:{a.id}", "res_model": "ir.access", "res_id": a.id,
                 "name": _("%(group)s can read every %(model)s record", group=a.group_id.name,
                           model=a.model_id.model),
                 "evidence": _("Access '%(name)s' (%(mod)s) has no limiting domain.", name=a.name,
                               mod=mods.get(a.id) or _("created in the interface"))}
                for a in lines if "r" in a.operation and (a.domain or "").strip() in always]

    # ------------------------------------------------------------------ SRV server configuration
    def _check_srv_001(self):
        if config["list_db"]:
            return [{"key": "list_db", "name": _("The database manager is reachable"),
                     "evidence": _("list_db is on, so /web/database/manager lists, backs up, restores and drops "
                                   "databases for anyone with the master password.")}]
        return []

    def _check_srv_002(self):
        stored = config["admin_passwd"]
        if not stored:
            return []  # empty: database management is disabled
        if crypt_context.identify(stored) == "plaintext":
            weak = stored == "admin" or len(stored) < 12
            return [{"key": "master", "severity": "critical" if weak else "medium",
                     "name": _("The master password is the default 'admin'") if stored == "admin" else
                     _("The master password is short and stored in plain text") if weak else
                     _("The master password is stored in plain text"),
                     "evidence": _("admin_passwd in the configuration file is not hashed%(weak)s.",
                                   weak=_(" and is weak") if weak else "")}]
        if crypt_context.verify("admin", stored):
            return [{"key": "master", "name": _("The master password is the default 'admin'"),
                     "evidence": _("admin_passwd is hashed, but the password is 'admin'.")}]
        return []

    def _check_srv_003(self):
        if config["dbfilter"] or config["db_name"]:
            return []
        from odoo.service import db
        try:
            names = db.list_dbs(force=True)
        except Exception as e:  # noqa: BLE001
            raise SkipCheck(_("Could not list the databases: %s", e)) from e
        if len(names) > 1:
            return [{"key": "dbfilter", "name": _("No database filter on a server with %(n)s databases", n=len(names)),
                     "evidence": _("dbfilter and db_name are empty, so every database on the server is reachable "
                                   "from this site's URL.")}]
        return []

    def _base_url(self):
        return self.env["ir.config_parameter"].get_str("web.base.url") or ""

    def _check_srv_004(self):
        if config["proxy_mode"]:
            return []
        if request and request.httprequest.headers.get("X-Forwarded-For"):
            why = _("This request came through a proxy (X-Forwarded-For is set)")
        elif self._base_url().startswith("https://"):
            why = _("web.base.url is HTTPS, which usually means a reverse proxy terminates TLS")
        else:
            return []
        return [{"key": "proxy_mode", "name": _("proxy_mode is off behind a proxy"),
                 "evidence": _("%(why)s, but proxy_mode is off: logs, audit trails and rate limits see the proxy's "
                               "IP address, not the user's.", why=why)}]

    def _check_srv_005(self):
        if config["workers"]:
            return []
        return [{"key": "workers", "name": _("Odoo runs as a single process (workers = 0)"),
                 "evidence": _("Single-process mode suits development. In production, one slow request blocks the "
                               "others, and there are no memory or time limits per request.")}]

    def _check_srv_006(self):
        url = urlparse(self._base_url())
        if not url.hostname:
            raise SkipCheck(_("web.base.url is not set."))
        if url.hostname in LOCAL_HOSTS:
            raise SkipCheck(_("web.base.url is a local address (%s).", url.hostname))
        if url.scheme != "https":
            return [{"key": "base_url", "name": _("The site is not served over HTTPS"),
                     "evidence": _("web.base.url is %(url)s: passwords and session cookies cross the network "
                                   "unencrypted.", url=self._base_url())}]
        return []

    def _check_srv_007(self):
        if config["dev_mode"]:
            return [{"key": "dev_mode", "name": _("The server runs with --dev"),
                     "evidence": _("dev_mode = %(m)s: development options (auto-reload, QWeb from disk, debugging "
                                   "on errors) are on.", m=",".join(config["dev_mode"]))}]
        return []

    # ------------------------------------------------------------------ EXP data exposure
    def _public_attachment_rows(self):
        self.env.cr.execute("""
            SELECT res_model, count(*), array_agg(id ORDER BY id)
              FROM ir_attachment
             WHERE public AND res_model IS NOT NULL AND res_model != ''
               AND res_model NOT LIKE 'website%%' AND NOT (res_model = ANY(%s))
               AND (url IS NULL OR url NOT LIKE '/web/assets/%%')
          GROUP BY res_model ORDER BY res_model""", [list(PUBLIC_ATTACHMENT_OK)])
        return self.env.cr.fetchall()

    def _check_exp_001(self):
        out = []
        for model, n, ids in self._public_attachment_rows():
            names = self.env["ir.attachment"].browse(ids[:3]).mapped("name")
            out.append({"key": f"model:{model}", "name": _("%(n)s public attachment(s) on %(model)s", n=n, model=model),
                        "evidence": _("Anyone with the link can download them, without logging in. Examples: "
                                      "%(names)s.", names=", ".join(names))})
        return out

    def _fix_exp_001(self, findings):
        models_ = [k.split(":", 1)[1] for k in findings.mapped("key") if k and k.startswith("model:")]
        total = 0
        for model, n, ids in self._public_attachment_rows():
            if model in models_:
                self.env["ir.attachment"].browse(ids).write({"public": False})
                total += n
        return _("%(n)s attachment(s) made private.", n=total)

    def _check_exp_002(self):
        if not self.env["ir.module.module"].search_count([("name", "=", "auth_signup"), ("state", "=", "installed")]):
            return []
        ICP = self.env["ir.config_parameter"]
        if ICP.get_str("auth_signup.invitation_scope") != "b2c":
            return []
        tid = ICP.get_int("base.template_portal_user_id")
        tmpl = self.env["res.users"].with_context(active_test=False).browse(tid).exists()
        if tmpl and not tmpl.share:
            return [{"key": "signup", "severity": "critical", "name": _("Anyone can sign up as an internal user"),
                     "evidence": _("Free sign-up is on and the template user '%(user)s' is an internal user, so every "
                                   "new account gets employee access.", user=tmpl.name)}]
        return [{"key": "signup", "severity": "low", "name": _("Anyone can create a portal account"),
                 "evidence": _("Free sign-up is on (Settings › Customer Account: On free sign up). New accounts "
                               "get portal access only.")}]

    def _check_exp_003(self):
        servers = self.env["ir.mail_server"].search([("smtp_encryption", "=", "none")])
        return [{"key": f"mail_server:{s.id}", "res_model": "ir.mail_server", "res_id": s.id,
                 "name": _("Outgoing mail server '%(name)s' doesn't use TLS", name=s.name),
                 "evidence": _("%(host)s:%(port)s, encryption none: the login and every email cross the network "
                               "unencrypted.", host=s.smtp_host, port=s.smtp_port)}
                for s in servers if (s.smtp_host or "") not in LOCAL_HOSTS]

    # ------------------------------------------------------------------ AUT automation
    def _check_aut_001(self):
        """Code shipped in a module is under version control and code review. Code typed into a server or automated
        action in the interface is not: those actions are listed, and flagged medium when changed recently."""
        actions = self.env["ir.actions.server"].search([("state", "=", "code")])
        shipped = self._xmlid_modules("ir.actions.server", actions.ids)
        recent = fields.Datetime.now() - timedelta(days=self.threshold or 30)
        out = []
        for a in actions.filtered(lambda a: a.id not in shipped):
            fresh = a.write_date and a.write_date > recent
            out.append({"key": f"action:{a.id}", "res_model": "ir.actions.server", "res_id": a.id,
                        "severity": "medium" if fresh else "low",
                        "name": _("Server action '%(name)s' runs code written in the interface%(fresh)s", name=a.name,
                                  fresh=_(", changed recently") if fresh else ""),
                        "evidence": _("Model %(model)s, %(lines)s line(s) of code, created by %(creator)s on %(cdate)s, "
                                      "last changed %(date)s by %(user)s.", model=a.model_id.model,
                                      lines=len((a.code or "").splitlines()), creator=a.create_uid.name,
                                      cdate=fields.Date.to_string(a.create_date),
                                      date=fields.Date.to_string(a.write_date), user=a.write_uid.name)})
        return out

    def _check_aut_002(self):
        admins = self.env.ref("base.group_system").all_user_ids
        crons = self.env["ir.cron"].search([("user_id", "in", admins.ids)])
        mods = self._xmlid_modules("ir.cron", crons.ids)
        return [{"key": f"cron:{c.id}", "res_model": "ir.cron", "res_id": c.id,
                 "name": _("Scheduled action '%(name)s' runs as %(user)s", name=c.name, user=c.user_id.name),
                 "evidence": _("It runs with Settings rights (%(mod)s). A scheduled action rarely needs more than "
                               "the rights of a dedicated technical user.",
                               mod=mods.get(c.id) or _("created in the interface"))}
                for c in crons if self._is_custom(mods.get(c.id))]

    # ------------------------------------------------------------------ MOD modules
    def _check_mod_001(self):
        base = self.env["ir.module.module"].search([("name", "=", "base")], limit=1)
        if base.demo:
            n = self.env["ir.module.module"].search_count([("demo", "=", True), ("state", "=", "installed")])
            return [{"key": "demo", "name": _("Demo data is loaded"),
                     "evidence": _("%(n)s installed modules loaded demo data: sample users, partners and records, "
                                   "some with well-known passwords.", n=n)}]
        return []

    def _check_mod_002(self):
        mods = self.env["ir.module.module"].search([("state", "=", "installed"), "|",
                                                    ("name", "=like", "test_%"), ("name", "=", "base_import_module")])
        return [{"key": f"module:{m.name}", "res_model": "ir.module.module", "res_id": m.id,
                 "severity": "low" if m.name == "base_import_module" else "high",
                 "name": _("Module %(name)s is installed", name=m.name),
                 "evidence": _("Lets administrators upload data modules, including server actions and views.")
                 if m.name == "base_import_module" else
                 _("Test modules add models, routes and data meant only for Odoo's own test suite.")}
                for m in mods]

    def _check_mod_003(self):
        mods = self.env["ir.module.module"].search([("state", "=", "installed")])
        return [{"key": f"module:{m.name}", "res_model": "ir.module.module", "res_id": m.id,
                 "name": _("Custom module %(name)s has no %(what)s", name=m.name,
                           what=_("author") if not m.author else _("version")),
                 "evidence": _("Without an author and version, nobody can tell who maintains it or which code is "
                               "running.")}
                for m in mods if self._is_custom(m.name) and (not m.author or not m.latest_version)]

    def _check_mod_004(self):
        path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "advisories.json")
        with open(path) as fh:
            feed = json.load(fh).get("advisories", [])
        if not feed:
            raise SkipCheck(_("The advisory feed shipped with this version is empty."))
        installed = {m.name: m for m in self.env["ir.module.module"].search([("state", "=", "installed")])}
        out = []
        for adv in feed:
            m = installed.get(adv["module"])
            if m and (m.latest_version or "") < adv.get("fixed_in", "~"):
                out.append({"key": f"advisory:{adv['id']}", "res_model": "ir.module.module", "res_id": m.id,
                            "severity": adv.get("severity", "high"),
                            "name": _("%(module)s: %(title)s", module=m.name, title=adv["title"]),
                            "evidence": _("Installed %(v)s; fixed in %(fixed)s (%(id)s).", v=m.latest_version,
                                          fixed=adv.get("fixed_in"), id=adv["id"])})
        return out

    # ------------------------------------------------------------------ AUD audit coverage (Octaverse Audit Log)
    def _audit_installed(self):
        return "audit.log" in self.env

    def _check_aud_001(self):
        if self._audit_installed():
            return []
        return [{"key": "audit_log", "name": _("No audit log"),
                 "evidence": _("Nothing records who changed user rights, bank accounts or settings, beyond the "
                               "chatter of a few tracked fields.")}]

    def _check_aud_002(self):
        if not self._audit_installed():
            raise SkipCheck(_("The Audit Log app is not installed."))
        raw = self.env["ir.config_parameter"].get_str("octaverse_audit.last_verify")
        if not raw:
            return [{"key": "never", "severity": "low", "name": _("The audit log's integrity was never verified"),
                     "evidence": _("Run Audit Log › Configuration › Verify Integrity.")}]
        res = json.loads(raw)
        if not res.get("ok"):
            return [{"key": "chain", "name": _("The audit log's hash chain is broken"),
                     "evidence": _("Verification on %(date)s found %(n)s problem(s) in %(c)s entries: entries were "
                                   "edited, removed or inserted outside Odoo.", date=res.get("date"),
                                   n=res.get("broken_count"), c=res.get("checked"))}]
        return []

    def _check_aud_003(self):
        if not self._audit_installed():
            raise SkipCheck(_("The Audit Log app is not installed."))
        ruled = set(self.env["audit.rule"].search([]).mapped("model_id.model"))
        out = []
        for model in AUDIT_MODELS:
            if model in self.env and model not in ruled:
                m = self.env["ir.model"]._get(model)
                out.append({"key": f"model:{model}", "res_model": "ir.model", "res_id": m.id,
                            "name": _("No audit rule on %(name)s", name=m.name),
                            "evidence": _("Changes to %(model)s (%(name)s) are not logged.", model=model, name=m.name)})
        return out
