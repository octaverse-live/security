import base64
import gzip
import hashlib
import io
import json
import logging
import uuid
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import AccessError, UserError
from odoo.http import request
from odoo.tools import SQL

_logger = logging.getLogger(__name__)

OPERATIONS = [("create", "Created"), ("write", "Changed"), ("unlink", "Deleted"), ("read", "Opened"),
              ("export", "Exported"), ("print", "Printed"), ("restore", "Restored"), ("purge", "Purged")]
ORIGINS = [("ui", "Web UI"), ("jsonrpc", "JSON-RPC"), ("xmlrpc", "XML-RPC"), ("json2", "JSON-2 API"),
           ("http", "Website / HTTP"), ("cron", "Scheduled Action"), ("import", "Import"), ("restore", "Restore"),
           ("system", "System / Shell")]
SEAL_LOCK = 70417301  # advisory lock id for sealing
SEAL_COLUMNS = ("content_hash", "prev_hash", "chain_hash", "seal_seq", "sealed_date")
GENESIS = "0" * 64
P_LAST_VERIFY = "octaverse_audit.last_verify"
P_HEAD = "octaverse_audit.head"
P_SIEM_SEQ = "octaverse_audit.siem_last_seq"


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


GUARD_FUNCTION = """
    CREATE OR REPLACE FUNCTION octaverse_audit_guard() RETURNS trigger AS $$
    BEGIN
        IF TG_OP = 'DELETE' THEN
            IF current_setting('octaverse_audit.purge', true) = 'on' THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION 'Audit entries are append-only: % rows cannot be deleted', TG_TABLE_NAME;
        END IF;
        IF TG_TABLE_NAME = 'audit_log' AND OLD.chain_hash IS NULL
           AND (to_jsonb(NEW) - ARRAY['content_hash','prev_hash','chain_hash','seal_seq','sealed_date'])
             = (to_jsonb(OLD) - ARRAY['content_hash','prev_hash','chain_hash','seal_seq','sealed_date'])
           AND (OLD.content_hash IS NULL OR NEW.content_hash = OLD.content_hash) THEN
            RETURN NEW;  -- hashing and sealing a new entry
        END IF;
        RAISE EXCEPTION 'Audit entries are append-only: % rows cannot be modified', TG_TABLE_NAME;
    END;
    $$ LANGUAGE plpgsql;
"""


def install_guard(cr, table):
    """Block UPDATE and DELETE on an audit table at the database level (purges set a transaction flag)."""
    cr.execute(GUARD_FUNCTION)
    cr.execute(SQL("DROP TRIGGER IF EXISTS octaverse_audit_guard ON %(t)s; "
                   "CREATE TRIGGER octaverse_audit_guard BEFORE UPDATE OR DELETE ON %(t)s "
                   "FOR EACH ROW EXECUTE FUNCTION octaverse_audit_guard();", t=SQL.identifier(table)))


class AuditLog(models.Model):
    _name = "audit.log"
    _description = "Audit Log Entry"
    _order = "id desc"
    _rec_name = "res_name"
    _log_access = False  # date and user_id say who wrote the entry; no extra columns or foreign keys to check

    date = fields.Datetime(required=True, readonly=True, index=True, default=fields.Datetime.now)
    user_id = fields.Many2one("res.users", "User", readonly=True, index=True, ondelete="restrict")
    is_sudo = fields.Boolean("As Superuser", readonly=True,
                             help="The change was made by code running with elevated rights on behalf of this user.")
    company_id = fields.Many2one("res.company", readonly=True)
    model = fields.Char("Model name", readonly=True)
    model_id = fields.Many2one("ir.model", "Model", compute="_compute_model_id", search="_search_model_id")
    res_id = fields.Integer("Record ID", readonly=True)
    res_name = fields.Char("Record", readonly=True)
    operation = fields.Selection(OPERATIONS, readonly=True)
    origin = fields.Selection(ORIGINS, readonly=True)
    route = fields.Char(readonly=True)
    ip = fields.Char("IP Address", readonly=True)
    user_agent = fields.Char(readonly=True)
    session_hash = fields.Char("Session", readonly=True, help="Hash of the session id, never the session id itself.")
    request_id = fields.Char("Request", readonly=True,
                             help="Entries made by the same request or transaction share this id.")
    details = fields.Text(readonly=True)
    record_count = fields.Integer("Records", readonly=True)
    line_ids = fields.One2many("audit.log.line", "log_id", "Change lines", readonly=True)
    change_summary = fields.Char("Changes", compute="_compute_change_summary")
    content_hash = fields.Char(readonly=True, copy=False)
    prev_hash = fields.Char("Previous Hash", readonly=True, copy=False)
    chain_hash = fields.Char(readonly=True, copy=False)
    seal_seq = fields.Integer("Chain Position", readonly=True, copy=False, index="btree_not_null")
    sealed_date = fields.Datetime(readonly=True, copy=False)
    can_restore = fields.Boolean(compute="_compute_can_restore")

    # ------------------------------------------------------------------ database protection
    # Few, targeted indexes: every index is paid for on each audited write.
    _record_idx = models.Index("(model, res_id, id DESC)")

    def init(self):
        install_guard(self.env.cr, self._table)

    @api.model_create_multi
    def create(self, vals_list):
        if not self.env.context.get("audit_internal"):
            raise AccessError(_("Audit entries are written by the system only."))
        return super().create(vals_list)

    def write(self, vals):
        raise AccessError(_("Audit entries can't be modified."))

    def unlink(self):
        raise AccessError(_("Audit entries can't be deleted."))

    # ------------------------------------------------------------------ computed
    def _compute_model_id(self):
        models_by_name = {m.model: m for m in self.env["ir.model"].sudo().search([("model", "in", self.mapped("model"))])}
        for log in self:
            log.model_id = models_by_name.get(log.model)

    def _search_model_id(self, operator, value):
        ids = self.env["ir.model"].sudo()._search([("id", operator, value)] if operator != "ilike"
                                                   else [("name", "ilike", value)])
        return [("model", "in", self.env["ir.model"].sudo().browse(ids).mapped("model"))]

    @api.depends("line_ids")
    def _compute_change_summary(self):
        for log in self:
            parts = [(l._list_diff() or f"{l.field_label}: {l.old_display or '–'} → {l.new_display or '–'}")
                     if log.operation == "write"
                     else f"{l.field_label}: {l.new_display or l.old_display or '–'}" for l in log.line_ids[:4]]
            more = len(log.line_ids) - 4
            log.change_summary = "; ".join(parts) + (_(" (+%s more)", more) if more > 0 else "") if parts \
                else (log.details or "").split("\n")[0][:160]

    def _compute_can_restore(self):
        officer = self.env.user.has_group("octaverse_audit_log.group_security_officer")
        for log in self:
            log.can_restore = bool(officer and log.operation == "write" and log.model in self.env
                                   and any(l.restorable for l in log.line_ids))

    # ------------------------------------------------------------------ writing entries
    @api.model
    def _request_info(self):
        info = {"ip": False, "user_agent": False, "route": False, "session_hash": False}
        try:
            if request and request.httprequest:
                hr = request.httprequest
                info.update(ip=hr.remote_addr, user_agent=(hr.headers.get("User-Agent") or "")[:250],
                            route=hr.path[:250])
                sid = getattr(request.session, "sid", None)
                if sid:
                    info["session_hash"] = sha(sid)[:16]
        except RuntimeError:  # no request bound to this thread
            pass
        return info

    @api.model
    def _audit_origin(self, route):
        ctx = self.env.context
        if ctx.get("audit_origin"):
            return ctx["audit_origin"]
        if ctx.get("import_file"):
            return "import"
        if ctx.get("ir_cron_progress_id"):
            return "cron"
        if not route:
            return "system"
        if route.startswith("/xmlrpc"):
            return "xmlrpc"
        if route.startswith("/jsonrpc"):
            return "jsonrpc"
        if route.startswith("/json/"):
            return "json2"
        if route.startswith(("/web", "/odoo", "/report")):
            return "ui"
        return "http"

    @api.model
    def _request_id(self):
        cache = self.env.cr.cache  # cleared at commit and rollback: one id per transaction
        rid = cache.get("octaverse_audit_request_id")
        if not rid:
            rid = cache["octaverse_audit_request_id"] = uuid.uuid4().hex[:16]
        return rid

    @api.model
    def _log(self, entries):
        """entries: dicts with model, res_id, res_name, operation and optionally lines
        [(field, label, old_raw, new_raw, old_display, new_display, masked, restorable)], details, record_count."""
        if not entries:
            return self.browse()
        info = self._request_info()
        base = dict(info, user_id=self.env.uid, is_sudo=bool(self.env.su), company_id=self.env.company.id,
                    origin=self._audit_origin(info["route"]), request_id=self._request_id(), date=fields.Datetime.now())
        vals_list = []
        for e in entries:
            vals = dict(base, model=e["model"], res_id=e.get("res_id") or 0, res_name=(e.get("res_name") or "")[:250],
                        operation=e["operation"], details=e.get("details") or False,
                        record_count=e.get("record_count") or 0)
            vals["line_ids"] = [(0, 0, {
                "field_name": f, "field_label": label, "old_value": json.dumps(o, default=str),
                "new_value": json.dumps(n, default=str), "old_display": (od or "")[:500], "new_display": (nd or "")[:500],
                "masked": masked, "restorable": restorable,
            }) for f, label, o, n, od, nd, masked, restorable in e.get("lines", [])]
            vals["content_hash"] = self._hash_values(vals)
            vals_list.append(vals)
        return self._insert(vals_list)

    LOG_COLUMNS = ("date", "user_id", "is_sudo", "company_id", "model", "res_id", "res_name", "operation", "origin",
                   "route", "ip", "user_agent", "session_hash", "request_id", "details", "record_count",
                   "content_hash")
    LINE_COLUMNS = ("field_name", "field_label", "old_value", "new_value", "old_display", "new_display", "masked",
                    "restorable")

    @api.model
    def _insert(self, vals_list):
        """Bulk COPY with pre-allocated ids: the log is append-only and its rows are built here,
        so the ORM would add nothing but cost to the audited transaction."""
        cr = self.env.cr
        cr.execute("SELECT nextval('audit_log_id_seq') FROM generate_series(1, %s)", [len(vals_list)])
        ids = [r[0] for r in cr.fetchall()]
        chars = {"model", "res_name", "route", "ip", "user_agent", "session_hash", "request_id",
                 "field_name", "field_label", "old_display", "new_display"}

        def cell(c, v):
            if v is None or v is False and c not in ("is_sudo", "masked", "restorable"):
                return "\\N"
            if isinstance(v, bool):
                return "t" if v else "f"
            if c in chars and isinstance(v, str):
                v = v.strip()
            v = str(v)
            return v.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")

        log_buf, line_buf = io.StringIO(), io.StringIO()
        for log_id, v in zip(ids, vals_list):
            log_buf.write(f"{log_id}\t" + "\t".join(cell(c, v.get(c)) for c in self.LOG_COLUMNS) + "\n")
            for _c, _i, l in v.get("line_ids", []):
                line_buf.write(f"{log_id}\t" + "\t".join(cell(c, l.get(c)) for c in self.LINE_COLUMNS)
                               + "\n")
        log_buf.seek(0)
        cr._obj.copy_expert(f"COPY audit_log (id, {', '.join(self.LOG_COLUMNS)}) FROM STDIN", log_buf)
        if line_buf.tell():
            line_buf.seek(0)
            cr._obj.copy_expert(f"COPY audit_log_line (log_id, {', '.join(self.LINE_COLUMNS)}) FROM STDIN",
                                line_buf)
        return self.sudo().browse(ids)

    @staticmethod
    def _digest(d, lines):
        """SHA-256 of an entry's content. Char values are stripped, as the ORM stores them."""
        c = lambda v: (v or "").strip() if isinstance(v, str) else ""  # noqa: E731
        t = lambda v: v or ""  # noqa: E731
        payload = {
            "date": d["date"], "user": d["user"] or 0, "sudo": bool(d["sudo"]), "company": d["company"] or 0,
            "model": c(d["model"]), "res_id": d["res_id"] or 0, "res_name": c(d["res_name"]), "op": d["op"] or "",
            "origin": d["origin"] or "", "route": c(d["route"]), "ip": c(d["ip"]), "ua": c(d["ua"]),
            "session": c(d["session"]), "request": c(d["request"]), "details": t(d["details"]),
            "count": d["count"] or 0,
            "lines": sorted([c(l[0]), t(l[1]), t(l[2]), c(l[3]), c(l[4]), bool(l[5])] for l in lines),
        }
        return sha(json.dumps(payload, sort_keys=True, ensure_ascii=False))

    @api.model
    def _hash_values(self, vals):
        date = vals["date"] if isinstance(vals["date"], str) else fields.Datetime.to_string(vals["date"])
        return self._digest({
            "date": date, "user": vals.get("user_id"), "sudo": vals.get("is_sudo"), "company": vals.get("company_id"),
            "model": vals.get("model"), "res_id": vals.get("res_id"), "res_name": vals.get("res_name"),
            "op": vals.get("operation"), "origin": vals.get("origin"), "route": vals.get("route"),
            "ip": vals.get("ip"), "ua": vals.get("user_agent"), "session": vals.get("session_hash"),
            "request": vals.get("request_id"), "details": vals.get("details"), "count": vals.get("record_count"),
        }, [(l["field_name"], l["old_value"], l["new_value"], l["old_display"], l["new_display"], l["masked"])
            for _c, _i, l in vals.get("line_ids", [])])

    def _hash_payload(self):
        """The entry's hash recomputed from what is stored now."""
        self.ensure_one()
        return self._digest({
            "date": fields.Datetime.to_string(self.date), "user": self.user_id.id, "sudo": self.is_sudo,
            "company": self.company_id.id, "model": self.model, "res_id": self.res_id, "res_name": self.res_name,
            "op": self.operation, "origin": self.origin, "route": self.route, "ip": self.ip, "ua": self.user_agent,
            "session": self.session_hash, "request": self.request_id, "details": self.details,
            "count": self.record_count,
        }, [(l.field_name, l.old_value, l.new_value, l.old_display, l.new_display, l.masked) for l in self.line_ids])

    # ------------------------------------------------------------------ hash chain
    @api.model
    def _seal(self):
        """Chain every unsealed entry, in id order, after the current head of the chain."""
        cr = self.env.cr
        cr.execute("SELECT pg_try_advisory_xact_lock(%s)", (SEAL_LOCK,))
        if not cr.fetchone()[0]:
            return 0
        cr.execute("SELECT chain_hash, seal_seq FROM audit_log WHERE chain_hash IS NOT NULL "
                   "ORDER BY seal_seq DESC LIMIT 1")
        row = cr.fetchone()
        prev, seq = (row[0], row[1]) if row else (GENESIS, 0)
        cr.execute("SELECT id, content_hash FROM audit_log WHERE chain_hash IS NULL AND content_hash IS NOT NULL "
                   "ORDER BY id")
        rows = cr.fetchall()
        now = fields.Datetime.now()
        for log_id, content in rows:
            seq += 1
            chain = sha(prev + content)
            cr.execute("UPDATE audit_log SET prev_hash=%s, chain_hash=%s, seal_seq=%s, sealed_date=%s WHERE id=%s",
                       (prev, chain, seq, now, log_id))
            prev = chain
        if rows:
            self.env["ir.config_parameter"].sudo().with_context(audit_skip=True).set_str(P_HEAD, f"{seq}:{prev}")
            self.invalidate_model(list(SEAL_COLUMNS))
        return len(rows)

    @api.model
    def _verify_chain(self, alert=True):
        """Recompute every entry's hash and walk the chain. Returns a summary dict."""
        self._seal()
        cr = self.env.cr
        purged = self._purged_seqs()
        broken, checked, prev_chain, prev_seq = [], 0, None, None
        last_id = 0
        while True:
            cr.execute("SELECT id FROM audit_log WHERE id > %s ORDER BY id LIMIT 2000", (last_id,))
            ids = [r[0] for r in cr.fetchall()]
            if not ids:
                break
            last_id = ids[-1]
            for log in self.sudo().browse(ids).with_context(prefetch_fields=True):
                checked += 1
                if log.content_hash != log._hash_payload():
                    broken.append((log.id, _("content changed")))
            self.env.invalidate_all()
        cr.execute("SELECT id, seal_seq, content_hash, prev_hash, chain_hash FROM audit_log "
                   "WHERE chain_hash IS NOT NULL ORDER BY seal_seq")
        for log_id, seq, content, prev, chain in cr.fetchall():
            if prev_seq is not None and seq != prev_seq + 1:
                missing = set(range(prev_seq + 1, seq))
                if not missing <= purged:
                    broken.append((log_id, _("%s entries missing before this one", len(missing - purged))))
                prev_chain = None  # a purge or a gap: start again from this entry's own link
            if prev_chain is not None and prev != prev_chain:
                broken.append((log_id, _("link to the previous entry broken")))
            if chain != sha((prev or "") + (content or "")):
                broken.append((log_id, _("chain hash wrong")))
            prev_chain, prev_seq = chain, seq
        head = self.env["ir.config_parameter"].sudo().get_str(P_HEAD)
        if head and prev_seq is not None:
            hseq, hhash = head.split(":", 1)
            if int(hseq) > prev_seq or (int(hseq) == prev_seq and hhash != prev_chain):
                broken.append((0, _("the newest entries were removed (chain head %s expected)", hseq)))
        result = {"ok": not broken, "checked": checked, "broken": broken[:50], "broken_count": len(broken),
                  "date": fields.Datetime.to_string(fields.Datetime.now())}
        self.env["ir.config_parameter"].sudo().with_context(audit_skip=True).set_str(P_LAST_VERIFY, json.dumps(
            {k: result[k] for k in ("ok", "checked", "broken_count", "date")}))
        if broken and alert:
            self.env["audit.alert"]._raise_alert(
                "chain", "critical", _("Audit log tampering detected"),
                _("Chain verification found %(n)s problem(s), first: entry %(id)s, %(why)s.",
                  n=len(broken), id=broken[0][0], why=broken[0][1]))
        return result

    @api.model
    def _purged_seqs(self):
        seqs = set()
        for details in self.sudo().search([("operation", "=", "purge")]).mapped("details"):
            try:
                for a, b in json.loads(details.split("\n", 1)[1]).get("seq_ranges", []):
                    seqs |= set(range(a, b + 1))
            except (ValueError, IndexError, AttributeError):
                continue
        return seqs

    @api.model
    def action_verify_chain(self):
        if not self.env.user.has_group("octaverse_audit_log.group_security_officer"):
            raise AccessError(_("Only Security Officers can verify the audit log."))
        res = self._verify_chain()
        msg = (_("All %s entries verified: no changes, no gaps.", res["checked"]) if res["ok"] else
               _("%(n)s problem(s) found in %(c)s entries. A critical alert was raised.",
                 n=res["broken_count"], c=res["checked"]))
        return {"type": "ir.actions.client", "tag": "display_notification",
                "params": {"title": _("Audit log verification"), "message": msg,
                           "type": "success" if res["ok"] else "danger", "sticky": not res["ok"]}}

    @api.model
    def _cron_seal(self):
        self._seal()

    @api.model
    def _cron_verify(self):
        self._verify_chain()

    # ------------------------------------------------------------------ retention
    @api.model
    def _cron_purge(self):
        ICP = self.env["ir.config_parameter"].sudo()
        if ICP.get_bool("octaverse_audit.legal_hold"):
            _logger.info("Audit log purge skipped: legal hold is on")
            return
        self._seal()
        now = fields.Datetime.now()
        doomed = self.browse()
        for rule in self.env["audit.rule"].sudo().search([("retention_days", ">", 0)]):
            doomed |= self.sudo().search([("model", "=", rule.model_name), ("operation", "not in", ("purge",)),
                                          ("date", "<", now - timedelta(days=rule.retention_days))])
        sec_days = ICP.get_int("octaverse_audit.security_retention_days")
        if sec_days > 0:
            from .audit_rule import ALWAYS_AUDITED
            doomed |= self.sudo().search([("model", "in", list(ALWAYS_AUDITED)), ("operation", "!=", "purge"),
                                          ("date", "<", now - timedelta(days=sec_days))])
        doomed = doomed.filtered("chain_hash")
        login_days = ICP.get_int("octaverse_audit.login_retention_days", 365)
        logins = self.env["audit.login"].sudo().search([("date", "<", now - timedelta(days=login_days))]) \
            if login_days > 0 else self.env["audit.login"]
        if not doomed and not logins:
            return
        self._purge(doomed, logins)

    def _purge(self, logs, logins):
        seqs = sorted(logs.mapped("seal_seq"))
        ranges = []
        for s in seqs:
            if ranges and s == ranges[-1][1] + 1:
                ranges[-1][1] = s
            else:
                ranges.append([s, s])
        archive = "\n".join(json.dumps({
            "id": l.id, "seq": l.seal_seq, "date": fields.Datetime.to_string(l.date), "user": l.user_id.login,
            "model": l.model, "res_id": l.res_id, "record": l.res_name, "operation": l.operation, "ip": l.ip,
            "origin": l.origin, "details": l.details, "chain_hash": l.chain_hash, "content_hash": l.content_hash,
            "lines": [[x.field_name, x.old_display, x.new_display] for x in l.line_ids]}, ensure_ascii=False)
            for l in logs.sorted("seal_seq"))
        att = self.env["ir.attachment"].sudo().create({
            "name": f"audit-archive-{fields.Date.today()}.jsonl.gz", "res_model": "audit.log",
            "raw": gzip.compress(archive.encode()), "mimetype": "application/gzip"}) if logs else False
        self.env.cr.execute("SET LOCAL octaverse_audit.purge = 'on'")
        if logs:
            self.env.cr.execute("DELETE FROM audit_log_line WHERE log_id = ANY(%s)", (logs.ids,))
            self.env.cr.execute("DELETE FROM audit_log WHERE id = ANY(%s)", (logs.ids,))
        if logins:
            self.env.cr.execute("DELETE FROM audit_login WHERE id = ANY(%s)", (logins.ids,))
        self.env.cr.execute("SET LOCAL octaverse_audit.purge = 'off'")
        self.env.invalidate_all()
        summary = {"entries": len(logs), "logins": len(logins), "seq_ranges": ranges,
                   "archive_attachment": att.id if att else False}
        self._log([{"model": "audit.log", "res_id": 0, "res_name": _("Retention purge"), "operation": "purge",
                    "record_count": len(logs) + len(logins),
                    "details": _("%(e)s entries and %(l)s login records past their retention period were archived "
                                 "and removed.", e=len(logs), l=len(logins)) + "\n" + json.dumps(summary)}])

    # ------------------------------------------------------------------ SIEM
    @api.model
    def _cron_siem_push(self):
        ICP = self.env["ir.config_parameter"].sudo()
        url = ICP.get_str("octaverse_audit.siem_url")
        if not url:
            return
        self._seal()
        import requests
        last = ICP.get_int(P_SIEM_SEQ)
        logs = self.sudo().search([("seal_seq", ">", last)], order="seal_seq", limit=500)
        if not logs:
            return
        payload = [{
            "seq": l.seal_seq, "time": fields.Datetime.to_string(l.date) + "Z", "user": l.user_id.login,
            "user_id": l.user_id.id, "sudo": l.is_sudo, "company": l.company_id.name, "model": l.model,
            "res_id": l.res_id, "record": l.res_name, "operation": l.operation, "origin": l.origin, "ip": l.ip,
            "user_agent": l.user_agent, "request_id": l.request_id, "details": l.details, "count": l.record_count,
            "changes": [{"field": x.field_name, "old": x.old_display, "new": x.new_display, "masked": x.masked}
                        for x in l.line_ids],
            "hash": l.chain_hash} for l in logs]
        headers = {"Content-Type": "application/json"}
        token = ICP.get_str("octaverse_audit.siem_token")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            resp = requests.post(url, data=json.dumps(payload), headers=headers, timeout=15)
            resp.raise_for_status()
        except requests.RequestException as e:
            _logger.warning("Audit log SIEM push failed, will retry: %s", e)
            return
        ICP.with_context(audit_skip=True).set_str(P_SIEM_SEQ, str(logs[-1].seal_seq))

    # ------------------------------------------------------------------ restore
    def action_restore(self):
        self.ensure_one()
        if not self.env.user.has_group("octaverse_audit_log.group_security_officer"):
            raise AccessError(_("Only Security Officers can restore previous values."))
        if not self.can_restore:
            raise UserError(_("Nothing on this entry can be restored."))
        record = self.env[self.model].browse(self.res_id).exists()
        if not record:
            raise UserError(_("%s no longer exists.", self.res_name))
        vals = {l.field_name: json.loads(l.old_value) for l in self.line_ids if l.restorable}
        record.with_context(audit_origin="restore").write(vals)
        return {"type": "ir.actions.client", "tag": "display_notification",
                "params": {"title": _("Previous values restored"),
                           "message": _("%(n)s field(s) restored on %(rec)s. The restore is in the audit log too.",
                                        n=len(vals), rec=self.res_name), "type": "success",
                           "next": {"type": "ir.actions.act_window_close"}}}

    def action_open_record(self):
        self.ensure_one()
        if self.model not in self.env or not self.env[self.model].browse(self.res_id).exists():
            raise UserError(_("This record no longer exists."))
        return {"type": "ir.actions.act_window", "res_model": self.model, "res_id": self.res_id, "view_mode": "form"}


class AuditLogLine(models.Model):
    _name = "audit.log.line"
    _description = "Audit Log Change"
    _log_access = False
    _order = "id"

    log_id = fields.Many2one("audit.log", required=True, ondelete="restrict", index=True, readonly=True)
    field_name = fields.Char("Field", readonly=True)
    field_label = fields.Char("Field Label", readonly=True)
    old_value = fields.Text("Old value (raw)", readonly=True)
    new_value = fields.Text("New value (raw)", readonly=True)
    old_display = fields.Char("Old Value", readonly=True)
    new_display = fields.Char("New Value", readonly=True)
    masked = fields.Boolean(readonly=True)
    restorable = fields.Boolean(readonly=True)

    def _list_diff(self):
        """For many2many changes, "Groups: + Inventory / Administrator" reads better than both full lists."""
        try:
            old, new = json.loads(self.old_value or "null"), json.loads(self.new_value or "null")
        except ValueError:
            return ""
        if self.masked or not isinstance(old, list) or not isinstance(new, list):
            return ""
        before = [n for n in (self.old_display or "").split(", ") if n]
        after = [n for n in (self.new_display or "").split(", ") if n]
        added = [n for n in after if n not in before]
        removed = [n for n in before if n not in after]
        if not added and not removed:
            return ""
        return f"{self.field_label}: " + ", ".join([f"+ {n}" for n in added] + [f"− {n}" for n in removed])

    def init(self):
        install_guard(self.env.cr, self._table)

    @api.model_create_multi
    def create(self, vals_list):
        if not self.env.context.get("audit_internal"):
            raise AccessError(_("Audit entries are written by the system only."))
        return super().create(vals_list)

    def write(self, vals):
        raise AccessError(_("Audit entries can't be modified."))

    def unlink(self):
        raise AccessError(_("Audit entries can't be deleted."))
