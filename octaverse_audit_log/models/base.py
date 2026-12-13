from odoo import api, fields, models
from odoo.tools import html2plaintext

from .audit_rule import IGNORED_FIELDS, NEVER_AUDITED, is_masked_name

RESTORABLE_TYPES = {"char", "text", "html", "integer", "float", "monetary", "boolean", "date", "datetime",
                    "selection", "many2one"}
MASK = "••••••"


class Base(models.AbstractModel):
    _inherit = "base"

    # ------------------------------------------------------------------ what to log
    def _audit_config(self, operation):
        """The audit settings for this model and operation, or None when nothing is logged."""
        if (self._transient or self._abstract or self._name in NEVER_AUDITED or self._name.startswith("audit.log")
                or self.env.context.get("audit_skip") or not self.pool.ready or "audit.rule" not in self.pool):
            return None
        conf = self.env["audit.rule"]._audit_map().get(self._name)
        if not conf or operation not in conf["ops"]:
            return None
        if conf["users"] and self.env.uid not in conf["users"]:
            return None
        return conf

    def _audit_field_names(self, conf, names):
        out = []
        for name in names:
            field = self._fields.get(name)
            if (not field or name in IGNORED_FIELDS or name in conf["except"] or field.type == "one2many"
                    or (not field.store and not field.inverse and field.type != "many2many" and name != "password")
                    or (conf["fields"] is not None and name not in conf["fields"])):
                continue
            out.append(name)
        return out

    def _audit_is_masked(self, record, name, conf):
        if name in conf["masked"] or is_masked_name(name) or self._fields[name].type == "binary":
            return True
        # system parameters: mask the value of secret-looking keys
        return (self._name == "ir.config_parameter" and name == "value"
                and is_masked_name((record.key or "").rsplit(".", 1)[-1]))  # "smtp.password", not "auth_password_policy.minlength"

    def _audit_value(self, record, name):
        """(raw value for restore and hashing, human-readable value)"""
        field = self._fields[name]
        value = record[name]
        if field.type == "many2one":
            return value.id or False, value.display_name or ""
        if field.type in ("many2many", "one2many"):
            names = value[:20].mapped("display_name")
            return sorted(value.ids), ", ".join(n or "" for n in names) + (" …" if len(value) > 20 else "")
        if field.type == "selection":
            labels = dict(field._description_selection(self.env))
            return value or False, str(labels.get(value, value or ""))
        if field.type == "boolean":
            return bool(value), self.env._("Yes") if value else self.env._("No")
        if field.type == "date":
            return fields.Date.to_string(value) if value else False, fields.Date.to_string(value) if value else ""
        if field.type == "datetime":
            return (fields.Datetime.to_string(value) if value else False,
                    (fields.Datetime.to_string(value) + " UTC") if value else "")
        if field.type == "html":
            text = html2plaintext(value or "")
            return (str(value) if value else False), text[:300]
        if field.type in ("float", "monetary", "integer"):
            return value, ("" if value is False else f"{value:,}" if isinstance(value, int) else f"{value:,.2f}")
        if field.type in ("json", "properties"):
            return value or False, str(value or "")[:300]
        return value or False, str(value or "")

    def _audit_snapshot(self, records, names, conf):
        snap = {}
        for rec in records:
            row = {}
            for name in names:
                if self._audit_is_masked(rec, name, conf):
                    row[name] = (None, MASK, True)
                else:
                    raw, disp = self._audit_value(rec, name)
                    row[name] = (raw, disp, False)
            snap[rec.id] = row
        return snap

    def _audit_name(self):
        """A readable name for the entry, even for records whose display name is empty (order lines, for example)."""
        self.ensure_one()
        name = self.display_name
        if not name:  # lines: "P00020 · Ergonomic Chair"
            parts = [self[f].display_name for f in ("order_id", "move_id", "picking_id", "product_id")
                     if f in self._fields and self._fields[f].type == "many2one" and self[f]]
            name = " · ".join(p for p in parts if p)
        return name or f"{self._description} #{self.id}"

    def _audit_line(self, name, old, new):
        field = self._fields[name]
        cache = self.env.cr.cache.setdefault("octaverse_audit_labels", {})
        key = (self._name, name, self.env.lang)
        label = cache.get(key)
        if label is None:
            label = cache[key] = field._description_string(self.env) if hasattr(field, "_description_string") \
                else field.string
        masked = old[2] or new[2]
        # editable stored fields, including computed ones the user can override (readonly=False)
        restorable = not masked and field.type in RESTORABLE_TYPES and field.store and not field.readonly
        if masked:
            return (name, label, None, None, "", self.env._("changed"), True, False)
        return (name, label, old[0], new[0], old[1], new[1], False, restorable)

    # ------------------------------------------------------------------ hooks
    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        conf = records._audit_config("create") if records else None
        if conf:
            entries = []
            sudo = records.sudo().with_context(active_test=False)
            for rec, vals in zip(sudo, vals_list):
                names = self._audit_field_names(conf, vals.keys())
                snap = self._audit_snapshot(rec, names, conf)[rec.id]
                empty = (False, "", False)
                lines = [self._audit_line(n, empty, snap[n]) for n in names
                         if snap[n][2] or snap[n][0] not in (False, None, [], "")]
                entries.append({"model": self._name, "res_id": rec.id, "res_name": rec._audit_name(),
                                "operation": "create", "lines": lines})
            self.env["audit.log"]._log(entries)
        return records

    def write(self, vals):
        conf = self._audit_config("write") if self else None
        names = self._audit_field_names(conf, vals.keys()) if conf else []
        if not names:
            return super().write(vals)
        records = self.sudo().with_context(active_test=False)
        before = self._audit_snapshot(records, names, conf)
        res = super().write(vals)
        after = self._audit_snapshot(records, names, conf)
        entries = []
        for rec in records:
            lines = []
            for n in names:
                old, new = before[rec.id][n], after[rec.id][n]
                if old[2] or new[2]:
                    lines.append(self._audit_line(n, old, new))  # masked: written means changed
                elif old[0] != new[0]:
                    lines.append(self._audit_line(n, old, new))
            if lines:
                entries.append({"model": self._name, "res_id": rec.id, "res_name": rec._audit_name(),
                                "operation": "write", "lines": lines})
        self.env["audit.log"]._log(entries)
        return res

    def unlink(self):
        conf = self._audit_config("unlink") if self else None
        if not conf:
            return super().unlink()
        records = self.sudo().with_context(active_test=False)
        names = self._audit_field_names(conf, [n for n, f in self._fields.items()
                                               if f.store and f.type not in ("binary", "one2many", "html")])
        snap = self._audit_snapshot(records, names, conf)
        empty = (False, "", False)
        entries = [{"model": self._name, "res_id": rec.id, "res_name": rec._audit_name(), "operation": "unlink",
                    "lines": [self._audit_line(n, snap[rec.id][n], empty) for n in names
                              if not snap[rec.id][n][2] and snap[rec.id][n][0] not in (False, None, [], "")]}
                   for rec in records]
        res = super().unlink()
        self.env["audit.log"]._log(entries)
        return res

    def web_read(self, specification):
        res = super().web_read(specification)
        conf = self._audit_config("read") if self and len(self) <= 10 else None
        if conf:
            self.env["audit.log"]._log([{"model": self._name, "res_id": rec.id, "res_name": rec._audit_name(),
                                         "operation": "read"} for rec in self.sudo()])
        return res
