from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

# Security configuration is always audited, with or without rules. Field lists limit noisy models.
ALWAYS_AUDITED = {
    "res.users": None,
    "res.groups": None,
    "ir.access": None,  # Odoo 20: access rights and record rules
    "ir.config_parameter": None,
    "ir.cron": None,
    "ir.actions.server": None,
    "base.automation": None,
    "ir.module.module": ["state"],
    "audit.rule": None,
}
# fields never worth logging (bookkeeping, or changed by the system on every run)
IGNORED_FIELDS = {
    "write_date", "write_uid", "create_date", "create_uid", "__last_update", "display_name",
    "message_ids", "message_follower_ids", "activity_ids", "website_message_ids", "message_main_attachment_id",
    "rating_ids", "lastcall", "nextcall", "failure_count", "first_failure_date", "login_date", "totp_last_counter",
}
# never stored in clear: only "changed" is recorded
MASK_WORDS = ("password", "passwd", "secret", "token", "api_key", "apikey", "totp", "private_key", "signature_key")
NEVER_AUDITED = {"audit.log", "audit.log.line", "audit.login", "audit.alert", "mail.message", "mail.tracking.value",
                 "mail.followers", "mail.notification", "mail.activity", "bus.bus", "ir.attachment",
                 "res.users.log", "ir.logging", "ir.cron.trigger", "ir.cron.progress", "base.module.update"}


def is_masked_name(name):
    name = (name or "").lower()
    return any(w in name for w in MASK_WORDS)


class AuditRule(models.Model):
    _name = "audit.rule"
    _description = "Audit Rule"
    _order = "model_name"

    name = fields.Char(compute="_compute_name", store=True)
    model_id = fields.Many2one("ir.model", "Model", required=True, ondelete="cascade",
                               domain=[("transient", "=", False)])
    model_name = fields.Char(related="model_id.model", store=True, string="Technical Name")
    active = fields.Boolean(default=True)
    log_create = fields.Boolean("Creations", default=True)
    log_write = fields.Boolean("Changes", default=True)
    log_unlink = fields.Boolean("Deletions", default=True)
    log_read = fields.Boolean("Record Opens", help="Log when someone opens a record. Use for sensitive models only.")
    log_export = fields.Boolean("Exports", default=True)
    log_print = fields.Boolean("Report Prints", default=True)
    field_mode = fields.Selection([("all", "All fields"), ("only", "Only these fields"), ("except", "All except these")],
                                  default="all", required=True, string="Fields")
    field_ids = fields.Many2many("ir.model.fields", string="Field List",
                                domain="[('model_id', '=', model_id), ('store', '=', True)]")
    masked_field_ids = fields.Many2many("ir.model.fields", "audit_rule_masked_field_rel", "rule_id", "field_id",
                                        string="Masked Fields",
                                        domain="[('model_id', '=', model_id), ('store', '=', True)]",
                                        help="Recorded as changed, never with their values.")
    user_ids = fields.Many2many("res.users", string="Only These Users",
                                help="Leave empty to log everyone.")
    retention_days = fields.Integer("Keep For (days)", default=0, help="0 keeps entries forever.")
    history_action_id = fields.Many2one("ir.actions.act_window", readonly=True, copy=False)
    log_count = fields.Integer(compute="_compute_log_count")

    _model_unique = models.Constraint("unique(model_id)", "There is already a rule for this model.")

    @api.depends("model_id")
    def _compute_name(self):
        for rule in self:
            rule.name = rule.model_id.name or rule.model_name

    def _compute_log_count(self):
        groups = dict(self.env["audit.log"]._read_group([("model", "in", self.mapped("model_name"))], ["model"],
                                                         ["__count"]))
        for rule in self:
            rule.log_count = groups.get(rule.model_name, 0)

    @api.constrains("model_id")
    def _check_model(self):
        for rule in self:
            if rule.model_name in NEVER_AUDITED or (rule.model_name or "").startswith("audit."):
                raise ValidationError(_("%s can't be audited.", rule.model_id.name))

    # ------------------------------------------------------------------ cache of what to log
    @api.model
    @api.ormcache()
    def _audit_map(self):
        """{model: {ops: set, fields: set|None, except: set, masked: set, users: set, rule_id}} for audited models."""
        res = {}
        for model, field_list in ALWAYS_AUDITED.items():
            if model in self.env:
                res[model] = {"ops": {"create", "write", "unlink"}, "fields": set(field_list) if field_list else None,
                              "except": set(), "masked": set(), "users": set(), "rule_id": False, "always": True}
        for rule in self.sudo().search([("active", "=", True)]):
            if rule.model_name not in self.env:
                continue
            ops = {op for op, on in (("create", rule.log_create), ("write", rule.log_write), ("unlink", rule.log_unlink),
                                     ("read", rule.log_read), ("export", rule.log_export), ("print", rule.log_print)) if on}
            entry = res.setdefault(rule.model_name, {"ops": set(), "fields": None, "except": set(), "masked": set(),
                                                     "users": set(), "rule_id": False, "always": False})
            entry["ops"] |= ops
            names = set(rule.field_ids.mapped("name"))
            if rule.field_mode == "only" and not entry["always"]:
                entry["fields"] = names
            elif rule.field_mode == "except":
                entry["except"] |= names
            entry["masked"] |= set(rule.masked_field_ids.mapped("name"))
            entry["users"] = set(rule.user_ids.ids) if not entry["always"] else set()
            entry["rule_id"] = rule.id
        return res

    def _clear_audit_cache(self):
        self.env.transaction.invalidate_ormcache()

    # ------------------------------------------------------------------ "Audit History" in the record's Actions menu
    def _sync_history_action(self):
        for rule in self:
            if rule.active and not rule.history_action_id:
                rule.with_context(audit_skip=True).history_action_id = self.env["ir.actions.act_window"].sudo().create({
                    "name": _("Audit History"),
                    "res_model": "audit.log",
                    "view_mode": "list,form",
                    "domain": f"[('model', '=', '{rule.model_name}'), ('res_id', '=', active_id)]",
                    "context": "{'search_default_group_date': 0}",
                    "binding_model_id": rule.model_id.id,
                    "binding_view_types": "form",
                    "group_ids": [(6, 0, [self.env.ref("octaverse_audit_log.group_security_officer").id])],
                })
            elif rule.history_action_id:
                rule.history_action_id.sudo().binding_model_id = rule.model_id.id if rule.active else False

    @api.model_create_multi
    def create(self, vals_list):
        rules = super().create(vals_list)
        rules._sync_history_action()
        self._clear_audit_cache()
        return rules

    def write(self, vals):
        res = super().write(vals)
        if {"active", "model_id"} & set(vals):
            self._sync_history_action()
        self._clear_audit_cache()
        return res

    def unlink(self):
        actions = self.history_action_id
        res = super().unlink()
        actions.sudo().unlink()
        self._clear_audit_cache()
        return res

    def action_view_logs(self):
        self.ensure_one()
        return {"type": "ir.actions.act_window", "name": _("Audit Log: %s", self.name), "res_model": "audit.log",
                "view_mode": "list,form,pivot,graph", "domain": [("model", "=", self.model_name)]}
