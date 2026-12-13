import json
from datetime import timedelta
from unittest.mock import patch

import psycopg2

from odoo import Command, fields
from odoo.exceptions import AccessDenied, AccessError
from odoo.tests import TransactionCase, tagged
from odoo.tools import mute_logger


@tagged("post_install", "-at_install")
class TestAuditLog(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.Log = cls.env["audit.log"]
        cls.partner = cls.env["res.partner"].create({"name": "Harbor Point Dental", "phone": "+1 415 555 0100"})
        cls.rule = cls.env["audit.rule"].create({"model_id": cls.env.ref("base.model_res_partner").id})
        cls.clerk = cls.env["res.users"].create({
            "name": "Ana Clerk", "login": "ana_audit_test", "password": "Initial-pass-2026",
            "group_ids": [Command.set([cls.env.ref("base.group_user").id])]})

    def _logs(self, record, operation=None):
        domain = [("model", "=", record._name), ("res_id", "=", record.id)]
        if operation:
            domain.append(("operation", "=", operation))
        return self.Log.search(domain)

    # ------------------------------------------------------------------ change capture
    def test_change_is_logged_with_old_and_new_values(self):
        self.partner.with_user(self.env.ref("base.user_admin")).write({"phone": "+1 415 555 0199"})
        log = self._logs(self.partner, "write")[:1]
        self.assertEqual(log.user_id, self.env.ref("base.user_admin"))
        line = log.line_ids.filtered(lambda l: l.field_name == "phone")
        self.assertEqual(line.old_display, "+1 415 555 0100")
        self.assertEqual(line.new_display, "+1 415 555 0199")
        self.assertEqual(log.origin, "system")
        self.assertTrue(log.content_hash)
        self.assertIn("phone", log.change_summary.lower())
        # the record's Actions menu gets Audit History
        self.assertEqual(self.rule.history_action_id.binding_model_id, self.env.ref("base.model_res_partner"))

    def test_create_and_delete_are_logged(self):
        partner = self.env["res.partner"].create({"name": "Mission Bay Architects", "email": "ap@mba.example"})
        self.assertTrue(self._logs(partner, "create").line_ids.filtered(lambda l: l.field_name == "email"))
        pid = partner.id
        partner.unlink()
        log = self.Log.search([("model", "=", "res.partner"), ("res_id", "=", pid), ("operation", "=", "unlink")])
        self.assertEqual(log.res_name, "Mission Bay Architects")
        self.assertIn("ap@mba.example", log.line_ids.mapped("old_display"))

    def test_unaudited_model_is_not_logged(self):
        self.rule.active = False
        self.partner.write({"phone": "+1 415 555 0123"})
        self.assertFalse(self._logs(self.partner, "write"))

    def test_only_listed_fields(self):
        self.rule.write({"field_mode": "only", "field_ids": [Command.set(
            self.env["ir.model.fields"].search([("model", "=", "res.partner"), ("name", "=", "email")]).ids)]})
        self.partner.write({"phone": "+1 000", "email": "x@example.com"})
        self.assertEqual(self._logs(self.partner, "write").line_ids.mapped("field_name"), ["email"])

    def test_record_opens_when_enabled(self):
        self.rule.log_read = True
        self.partner.web_read({"name": {}})
        self.assertTrue(self._logs(self.partner, "read"))

    # ------------------------------------------------------------------ security configuration, always on
    def test_admin_group_change_logged_without_rules(self):
        self.env["audit.rule"].search([]).unlink()
        self.assertFalse(self.env["audit.rule"].search([]))
        settings = self.env.ref("base.group_system")
        self.clerk.write({"group_ids": [Command.link(settings.id)]})
        log = self._logs(self.clerk, "write")
        line = log.line_ids.filtered(lambda l: l.field_name == "group_ids")
        self.assertTrue(line)
        self.assertIn(settings.id, json.loads(line.new_value))
        self.assertNotIn(settings.id, json.loads(line.old_value))

    def test_password_change_is_masked(self):
        self.clerk.write({"password": "Brand-new-secret-77"})
        line = self._logs(self.clerk, "write").line_ids.filtered(lambda l: l.field_name == "password")
        self.assertTrue(line.masked)
        self.assertEqual(line.new_display, "changed")
        self.env.cr.execute("SELECT count(*) FROM audit_log_line WHERE old_value LIKE %s OR new_value LIKE %s "
                            "OR new_display LIKE %s", ["%Brand-new%"] * 3)
        self.assertEqual(self.env.cr.fetchone()[0], 0)

    def test_secret_system_parameter_is_masked(self):
        self.env["ir.config_parameter"].set_str("my_connector.api_token", "tok-123456")
        log = self.Log.search([("model", "=", "ir.config_parameter"), ("operation", "=", "create")], limit=1)
        value = log.line_ids.filtered(lambda l: l.field_name == "value")
        self.assertTrue(value.masked)
        self.assertNotIn("tok-123456", (value.new_display or "") + (value.new_value or ""))

    def test_access_rule_change_logged_without_rule(self):
        access = self.env["ir.access"].create({
            "name": "Portal can read partners", "model_id": self.env.ref("base.model_res_partner").id,
            "group_id": self.env.ref("base.group_portal").id, "operation": "r"})
        access.operation = "ru"
        log = self.Log.search([("model", "=", "ir.access"), ("res_id", "=", access.id),
                               ("operation", "=", "write")], limit=1)
        self.assertTrue(log, "changing an access rule must be logged with no audit rule")

    def test_policy_parameter_is_not_masked(self):
        self.env["ir.config_parameter"].set_int("auth_password_policy.minlength", 12)
        log = self.Log.search([("model", "=", "ir.config_parameter"),
                               ("res_name", "=", "auth_password_policy.minlength")], limit=1)
        value = log.line_ids.filtered(lambda l: l.field_name == "value")
        self.assertFalse(value.masked)
        self.assertEqual(value.new_display, "12")

    def test_group_change_summary_shows_added_group(self):
        self.clerk.write({"group_ids": [Command.link(self.env.ref("base.group_system").id)]})
        log = self.Log.search([("model", "=", "res.users"), ("res_id", "=", self.clerk.id)], limit=1)
        self.assertIn("Groups: + " + self.env.ref("base.group_system").display_name, log.change_summary)

    def test_api_key_creation_logged(self):
        self.env["res.users.apikeys"].with_user(self.clerk).sudo()._generate(
            None, "Nightly sync", fields.Datetime.now() + timedelta(days=30))
        self.assertTrue(self.Log.search([("model", "=", "res.users.apikeys"), ("operation", "=", "create"),
                                         ("res_name", "ilike", "Nightly sync")]))

    # ------------------------------------------------------------------ append-only
    def test_orm_cannot_change_or_delete(self):
        self.partner.write({"phone": "+1 1"})
        log = self._logs(self.partner, "write")
        with self.assertRaises(AccessError):
            log.write({"res_name": "edited"})
        with self.assertRaises(AccessError):
            log.unlink()
        with self.assertRaises(AccessError):
            self.Log.create({"model": "res.partner"})
        with self.assertRaises(AccessError):
            log.line_ids.unlink()

    @mute_logger("odoo.sql_db")
    def test_sql_cannot_change_or_delete(self):
        self.partner.write({"phone": "+1 2"})
        log = self._logs(self.partner, "write")
        with self.assertRaises(psycopg2.Error), self.env.cr.savepoint():
            self.env.cr.execute("UPDATE audit_log SET res_name = 'edited' WHERE id = %s", (log.id,))
        with self.assertRaises(psycopg2.Error), self.env.cr.savepoint():
            self.env.cr.execute("DELETE FROM audit_log WHERE id = %s", (log.id,))
        with self.assertRaises(psycopg2.Error), self.env.cr.savepoint():
            self.env.cr.execute("UPDATE audit_log_line SET new_display = 'x' WHERE log_id = %s", (log.id,))

    # ------------------------------------------------------------------ tamper evidence
    def _tamper(self, sql, params):
        self.env.cr.execute("ALTER TABLE audit_log DISABLE TRIGGER octaverse_audit_guard")
        self.env.cr.execute("ALTER TABLE audit_log_line DISABLE TRIGGER octaverse_audit_guard")
        self.env.cr.execute(sql, params)
        self.env.cr.execute("ALTER TABLE audit_log ENABLE TRIGGER octaverse_audit_guard")
        self.env.cr.execute("ALTER TABLE audit_log_line ENABLE TRIGGER octaverse_audit_guard")
        self.env.invalidate_all()

    def test_chain_verifies_when_untouched(self):
        for i in range(3):
            self.partner.write({"phone": f"+1 555 {i}"})
        res = self.Log._verify_chain()
        self.assertTrue(res["ok"], res["broken"])
        logs = self._logs(self.partner, "write").sorted("seal_seq")
        self.assertTrue(all(logs.mapped("chain_hash")))
        self.assertEqual(logs[1].prev_hash, logs[0].chain_hash)

    def test_direct_database_edit_is_detected(self):
        self.partner.write({"phone": "+1 555 0001"})
        self.partner.write({"phone": "+1 555 0002"})
        self.Log._seal()
        log = self._logs(self.partner, "write").sorted("seal_seq")[0]
        self._tamper("UPDATE audit_log_line SET new_display = '+1 999' WHERE log_id = %s", (log.id,))
        res = self.Log._verify_chain()
        self.assertFalse(res["ok"])
        self.assertIn(log.id, [b[0] for b in res["broken"]])
        self.assertTrue(self.env["audit.alert"].search([("key", "=", "chain"), ("severity", "=", "critical")]))

    def test_deleted_entry_is_detected(self):
        for i in range(3):
            self.partner.write({"phone": f"+1 555 1{i}"})
        self.Log._seal()
        middle = self._logs(self.partner, "write").sorted("seal_seq")[1]
        self._tamper("DELETE FROM audit_log_line WHERE log_id = %s; DELETE FROM audit_log WHERE id = %s",
                     (middle.id, middle.id))
        self.assertFalse(self.Log._verify_chain()["ok"])

    # ------------------------------------------------------------------ authentication
    def test_failed_logins_raise_alert(self):
        with self.registry_test_mode():
            for _i in range(5):
                # not assertRaises: it rolls back to a savepoint, which would discard the login history too
                try:
                    self.env["res.users"]._login({"login": "ana_audit_test", "password": "wrong", "type": "password"},
                                                 {"interactive": True})
                    self.fail("login should have been refused")
                except AccessDenied:
                    pass
        failed = self.env["audit.login"].search([("login", "=", "ana_audit_test"), ("result", "=", "failed")])
        self.assertGreaterEqual(len(failed), 5)
        self.assertEqual(failed[0].user_id, self.clerk)
        alert = self.env["audit.alert"].search([("key", "like", "failed_login:%ana_audit_test")])
        self.assertEqual(len(alert), 1)
        self.assertTrue(alert.activity_ids)

    def test_successful_login_recorded(self):
        with self.registry_test_mode():
            self.env["res.users"]._login({"login": "ana_audit_test", "password": "Initial-pass-2026",
                                          "type": "password"}, {"interactive": True})
        self.assertTrue(self.env["audit.login"].search([("login", "=", "ana_audit_test"), ("result", "=", "success")]))

    # ------------------------------------------------------------------ restore and retention
    def test_restore_previous_values(self):
        self.partner.write({"phone": "+1 415 555 0777"})
        log = self._logs(self.partner, "write")[:1]
        self.assertTrue(log.can_restore)
        log.action_restore()
        self.assertEqual(self.partner.phone, "+1 415 555 0100")
        self.assertEqual(self._logs(self.partner, "write")[:1].origin, "restore")

    def test_restore_needs_officer(self):
        self.partner.write({"phone": "+1 415 555 0778"})
        log = self._logs(self.partner, "write")[:1]
        with self.assertRaises(AccessError):
            log.with_user(self.clerk).action_restore()

    def test_retention_purge_respects_legal_hold_and_keeps_chain_valid(self):
        self.rule.retention_days = 30
        for i in range(3):
            self.partner.write({"phone": f"+1 555 3{i}"})
        later = fields.Datetime.now() + timedelta(days=40)
        ICP = self.env["ir.config_parameter"]
        ICP.set_bool("octaverse_audit.legal_hold", True)
        with patch("odoo.addons.octaverse_audit_log.models.audit_log.fields.Datetime.now", return_value=later):
            self.Log._cron_purge()
        self.assertEqual(len(self._logs(self.partner, "write")), 3)
        ICP.set_bool("octaverse_audit.legal_hold", False)
        with patch("odoo.addons.octaverse_audit_log.models.audit_log.fields.Datetime.now", return_value=later):
            self.Log._cron_purge()
        self.assertFalse(self._logs(self.partner, "write"))
        purge = self.Log.search([("operation", "=", "purge")], limit=1)
        self.assertTrue(purge)
        archive = self.env["ir.attachment"].browse(json.loads(purge.details.split("\n", 1)[1])["archive_attachment"])
        self.assertTrue(archive.exists())
        res = self.Log._verify_chain(alert=False)
        self.assertTrue(res["ok"], res["broken"])

    def test_non_officer_cannot_read_log(self):
        self.partner.write({"phone": "+1 9"})
        with self.assertRaises(AccessError):
            self.Log.with_user(self.clerk).search([]).read(["res_name"])
