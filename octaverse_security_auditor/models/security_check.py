import logging
import os

from odoo import _, api, fields, models
from odoo.exceptions import UserError

_logger = logging.getLogger(__name__)

SEVERITIES = [("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low"), ("info", "Info")]
SEVERITY_ORDER = {s: i for i, (s, _l) in enumerate(SEVERITIES)}
SEVERITY_WEIGHT = {"critical": 20, "high": 10, "medium": 4, "low": 1, "info": 0}
CATEGORY_CAP = 40  # no single category can take more than this many points off the score
CATEGORIES = [
    ("users", "Users and authentication"),
    ("privileges", "Privileges"),
    ("access", "Access rights"),
    ("server", "Server configuration"),
    ("data", "Data exposure"),
    ("automation", "Automation"),
    ("modules", "Modules"),
    ("code", "Custom code"),
    ("audit", "Audit coverage"),
]


class SkipCheck(Exception):
    """Raised by a check that can't be evaluated here. The reason is shown on the scan, so nobody mistakes
    'not checked' for 'passed'."""


class SecurityCheck(models.Model):
    """One check in the library. The logic lives in a method named after the code: USR-001 runs
    ``_check_usr_001()``, which returns a list of dicts, one per problem found:

        {"key": "user:7",            # stable id of the problem, so the finding keeps its history
         "name": "Admin uses ...",   # one line
         "evidence": "...",          # what was seen; never passwords, keys or tokens
         "res_model": "res.users", "res_id": 7,   # optional: the record concerned
         "location": "path/file.py:42",           # optional: for code findings
         "severity": "high"}                      # optional: overrides the check's default

    An optional ``_fix_usr_001(findings)`` makes the check fixable from the finding. Other modules add checks with a
    data record and these two methods."""

    _name = "security.check"
    _description = "Security Check"
    _order = "sequence, code"
    _rec_name = "code"

    code = fields.Char(required=True, readonly=True)
    name = fields.Char(required=True, translate=True)
    sequence = fields.Integer(default=10)
    category = fields.Selection(CATEGORIES, required=True)
    severity = fields.Selection(SEVERITIES, string="Default Severity", required=True)
    description = fields.Text(translate=True, help="What the check looks for, and why it matters.")
    remediation = fields.Text("How to Fix", translate=True)
    scan_type = fields.Selection([("config", "Configuration"), ("code", "Code")], required=True, default="config")
    threshold = fields.Integer("Limit", aggregator=False, help="The check's limit, where it has one (days, number of users, length).")
    threshold_label = fields.Char()
    skip_on_odoo_sh = fields.Boolean(help="Odoo.sh manages the server configuration, so this can't be checked there.")
    active = fields.Boolean(default=True)
    can_fix = fields.Boolean("One-Click Fix", compute="_compute_can_fix")
    fix_label = fields.Char(translate=True)
    finding_ids = fields.One2many("security.finding", "check_id")
    open_count = fields.Integer("Open Findings", compute="_compute_open_count")

    _code_unique = models.Constraint("unique(code)", "Each check code must be unique.")

    def _method(self, prefix):
        return f"_{prefix}_{self.code.lower().replace('-', '_')}"

    @api.depends("code")
    def _compute_can_fix(self):
        for check in self:
            check.can_fix = bool(check.code) and hasattr(self, check._method("fix")) and check._fix_available()

    def _fix_available(self):
        """A check can say its fix is unavailable here (a module it needs isn't installed)."""
        avail = getattr(self, self._method("fix_available"), None)
        return avail() if avail else True

    def _compute_open_count(self):
        data = dict(self.env["security.finding"]._read_group(
            [("check_id", "in", self.ids), ("state", "=", "open")], ["check_id"], ["__count"]))
        for check in self:
            check.open_count = data.get(check, 0)

    def _evaluate(self):
        """Run the check as superuser (checks are read-only) and return its problems."""
        self.ensure_one()
        method = getattr(self.sudo(), self._method("check"), None)
        if method is None:
            raise SkipCheck(_("No code is installed for this check."))
        return method() or []

    def _fix(self, findings):
        self.ensure_one()
        method = getattr(self.sudo(), self._method("fix"), None)
        if method is None or not self._fix_available():
            raise UserError(_("%(code)s has no one-click fix here. Follow the steps under How to Fix.", code=self.code))
        return method(findings)

    def action_open_findings(self):
        return {"type": "ir.actions.act_window", "res_model": "security.finding", "name": self.display_name,
                "view_mode": "list,form", "domain": [("check_id", "=", self.id)],
                "context": {"search_default_filter_active": 1}}

    @api.depends("code", "name")
    def _compute_display_name(self):
        for check in self:
            check.display_name = f"{check.code} · {check.name}" if check.code else check.name

    # ------------------------------------------------------------------ helpers for checks
    @api.model
    def _hosting(self):
        """Odoo.sh sets ODOO_STAGE in its containers; anything else is treated as on-premise."""
        return "odoo_sh" if os.environ.get("ODOO_STAGE") else "on_premise"

    @api.model
    def _standard_modules(self):
        """Modules published by Odoo S.A. Everything else is 'custom' for the purpose of these checks."""
        cache = self.env.cr.cache
        if "octaverse_sec_std" not in cache:
            self.env.cr.execute("SELECT name FROM ir_module_module WHERE author ILIKE %s", ["%Odoo S.A.%"])
            cache["octaverse_sec_std"] = {r[0] for r in self.env.cr.fetchall()}
        return cache["octaverse_sec_std"]

    @api.model
    def _xmlid_modules(self, model, ids):
        """{res_id: module} for records defined by a module (records created in the UI have none)."""
        if not ids:
            return {}
        self.env.cr.execute("SELECT res_id, module FROM ir_model_data WHERE model = %s AND res_id = ANY(%s)",
                            [model, list(ids)])
        return dict(self.env.cr.fetchall())

    @api.model
    def _is_custom(self, module):
        return not module or module not in self._standard_modules()
