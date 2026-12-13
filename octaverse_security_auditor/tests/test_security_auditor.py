import os
import tempfile
import time
from datetime import timedelta
from unittest.mock import patch

from odoo import fields
from odoo.exceptions import AccessError
from odoo.tests import HttpCase, TransactionCase, new_test_user, tagged
from odoo.tools import config

from odoo.addons.octaverse_security_auditor import static_scan

BAD_CODE = '''from odoo import http
from odoo.http import request


class Lookup(http.Controller):
    @http.route("/lookup", auth="public")
    def lookup(self, ref):
        request.env.cr.execute("SELECT id FROM sale_order WHERE name = '%s'" % ref)
        return str(request.env["res.partner"].sudo().search_count([]))
'''


@tagged("post_install", "-at_install")
class TestSecurityAuditor(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.Scan = cls.env["security.scan"]
        cls.Finding = cls.env["security.finding"]
        cls.admin = cls.env.ref("base.user_admin")
        cls.admin.password = "admin"
        cls.clerk = new_test_user(cls.env, login="sec_clerk", groups="base.group_user", name="Clerk")

    def _finding(self, code, state=None):
        dom = [("check_code", "=", code)] + ([("state", "=", state)] if state else [])
        return self.Finding.search(dom)

    def test_insecure_database_scores_below_50_with_three_criticals(self):
        self.env["ir.module.module"].search([("name", "=", "base")]).demo = True
        with patch.dict(config.options, {"list_db": True}):
            scan = self.Scan._run()
        self.assertLess(scan.score, 50)
        for code in ("USR-001", "SRV-001", "MOD-001"):
            f = self._finding(code, "open")
            self.assertTrue(f, f"{code} should be found")
            self.assertEqual(f[0].severity, "critical", code)

    def test_fixing_admin_password_marks_finding_fixed_and_raises_score(self):
        with patch.dict(config.options, {"list_db": True}):
            first = self.Scan._run()
            f = self._finding("USR-001", "open")
            self.assertTrue(f)
            self.admin.password = "a-much-longer-passphrase-2026"
            second = self.Scan._run()
        self.assertEqual(f.state, "fixed")
        self.assertTrue(f.fix_verified)
        self.assertGreater(second.score, first.score)
        self.assertEqual(second.fixed_count, 1)

    def test_same_problem_keeps_one_finding_across_scans(self):
        self.Scan._run()
        f = self._finding("USR-006")
        f.owner_id = self.clerk
        self.Scan._run()
        self.assertEqual(len(self._finding("USR-006")), 1)
        self.assertEqual(f.owner_id, self.clerk)

    def test_custom_sql_injection_is_critical_with_file_and_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod = os.path.join(tmp, "bad_module", "controllers")
            os.makedirs(mod)
            with open(os.path.join(mod, "main.py"), "w") as fh:
                fh.write(BAD_CODE)
            results = static_scan.scan_paths([os.path.join(tmp, "bad_module")])
            self.env.cr.cache["octaverse_sec_code"] = (results, 1)
            self.Scan._run("code")
        f = self._finding("COD-001", "open")
        self.assertEqual(len(f), 1)
        self.assertEqual(f.severity, "critical")
        self.assertEqual(f.location, "bad_module/controllers/main.py:8")
        self.assertTrue(self._finding("COD-002", "open"), "public route calling sudo() must be found too")

    def test_static_scan_ignores_parameterised_queries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ok_module")
            os.makedirs(path)
            with open(os.path.join(path, "models.py"), "w") as fh:
                fh.write('def f(cr, ref):\n    cr.execute("SELECT id FROM t WHERE name = %s", [ref])\n')
            self.assertEqual(static_scan.scan_paths([path]), [])

    def test_expired_acceptance_reopens_on_next_scan(self):
        self.Scan._run()
        f = self._finding("USR-006", "open")
        yesterday = fields.Date.context_today(f) - timedelta(days=1)
        f.write({"state": "accepted", "accept_reason": "Renaming next quarter", "accept_until": yesterday,
                 "accept_approver_id": self.admin.id})
        self.Scan._run()
        self.assertEqual(f.state, "open")

    def test_accepted_risk_counts_half(self):
        self.env["security.check"].search([("code", "!=", "USR-006")]).active = False  # one finding, no category cap
        self.Scan._run()
        before = self.Scan._score_values()["score"]
        f = self._finding("USR-006", "open")
        self.env["security.finding.decision"].create({
            "mode": "accept", "finding_ids": f.ids, "reason": "Renaming next quarter", "approver_id": self.admin.id,
            "until": fields.Date.context_today(f) + timedelta(days=30)}).action_confirm()
        self.assertEqual(f.state, "accepted")
        self.assertGreater(self.Scan._score_values()["score"], before)

    def test_false_positive_stays_and_does_not_count(self):
        self.Scan._run()
        f = self._finding("USR-006", "open")
        self.env["security.finding.decision"].create({
            "mode": "false_positive", "finding_ids": f.ids, "reason": "Test database"}).action_confirm()
        self.Scan._run()
        self.assertEqual(f.state, "false_positive")

    def test_marked_fixed_but_still_present_reopens(self):
        self.Scan._run()
        f = self._finding("USR-006", "open")
        f.action_mark_fixed()
        self.assertEqual(f.state, "fixed")
        self.Scan._run()
        self.assertEqual(f.state, "open")

    def test_one_click_fix_archives_stale_user(self):
        stale = new_test_user(self.env, login="sec_stale", groups="base.group_user", name="Stale")
        self.env.cr.execute("UPDATE res_users SET create_date = %s WHERE id = %s",
                            [fields.Datetime.now() - timedelta(days=200), stale.id])
        self.env.invalidate_all()
        self.Scan._run()
        f = self.Finding.search([("check_code", "=", "USR-003"), ("res_id", "=", stale.id)])
        self.assertTrue(f)
        action = f.action_fix_confirm()
        wizard = self.env["security.finding.decision"].with_context(action["context"]).create({})
        self.assertIn("Archive these users", wizard.fix_summary)
        self.assertTrue(stale.active, "nothing changes before the fix is confirmed")
        wizard.action_confirm()
        self.assertFalse(stale.active)
        self.Scan._run()
        self.assertTrue(f.fix_verified)

    def test_one_click_fix_makes_attachments_private(self):
        partner = self.env["res.partner"].create({"name": "Contract partner"})
        att = self.env["ir.attachment"].create({"name": "contract.pdf", "raw": b"%PDF", "res_model": "res.partner",
                                                "res_id": partner.id, "public": True})
        self.Scan._run()
        f = self.Finding.search([("check_code", "=", "EXP-001"), ("key", "=", "model:res.partner")])
        self.assertTrue(f)
        f.action_fix()
        self.assertFalse(att.public)

    def test_checks_change_nothing(self):
        users = self.env["res.users"].search_count([("active", "=", True)])
        self.Scan._run()
        self.assertEqual(self.env["res.users"].search_count([("active", "=", True)]), users)
        self.assertFalse(self.env["ir.config_parameter"].get_str("auth_totp.policy"))

    def test_evidence_never_contains_the_password(self):
        self.Scan._run()
        for f in self.Finding.search([]):
            self.assertNotIn("a-much-longer-passphrase", f.evidence or "")
            self.assertNotIn("'admin' is", (f.evidence or "").replace("login 'admin'", ""))

    def test_non_auditor_cannot_read_findings(self):
        self.Scan._run()
        with self.assertRaises(AccessError):
            self.Finding.with_user(self.clerk).search([]).read(["name"])
        with self.assertRaises(AccessError):
            self.Scan.with_user(self.clerk).search([]).read(["score"])

    def test_baseline_comparison(self):
        base = self.Scan._run()
        base.action_set_baseline()
        new_test_user(self.env, login="sec_exp", groups="base.group_user,base.group_allow_export", name="Exporter")
        later = self.Scan._run()
        self.assertEqual(later.baseline_id, base)
        self.assertEqual(later.baseline_new, 2, "the new user can export data and has no 2FA")
        self.assertEqual(later.baseline_resolved, 0)

    def test_reports_render(self):
        scan = self.Scan._run()
        self.assertIn("Security score", scan.dashboard_html)
        for ref in ("octaverse_security_auditor.action_report_security_summary",
                    "octaverse_security_auditor.action_report_security_detail"):
            html, _fmt = self.env["ir.actions.report"]._render_qweb_html(ref, scan.ids)
            self.assertIn(b"/100", html)

    def test_form_buttons_as_called_by_the_web_client(self):
        from odoo.service.model import call_kw
        scan = self.Scan._run()
        for method in ("action_run_scan", "action_run_code_scan", "action_set_baseline", "action_open_findings"):
            call_kw(self.Scan, method, [scan.ids], {})
        call_kw(self.Scan, "action_open_overview", [[]], {})
        self.assertEqual(self.Scan.search_count([("scan_type", "=", "code")]), 1)

    def test_500_users_scan_under_two_minutes(self):
        self.env["res.users"].with_context(no_reset_password=True, mail_create_nolog=True).create([
            {"name": f"Load User {i}", "login": f"load{i}@example.com",
             "group_ids": [(6, 0, [self.env.ref("base.group_user").id])]} for i in range(500)])
        start = time.monotonic()
        self.Scan._run()
        self.assertLess(time.monotonic() - start, 120)


@tagged("post_install", "-at_install")
class TestSecurityExport(HttpCase):
    def test_xlsx_export(self):
        scan = self.env["security.scan"]._run()
        self.authenticate("admin", "admin")
        res = self.url_open(f"/octaverse_security/xlsx/{scan.id}")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.content.startswith(b"PK"))
