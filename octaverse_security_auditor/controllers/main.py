import datetime
import io

import xlsxwriter

from odoo import http
from odoo.exceptions import AccessError
from odoo.http import request
from odoo.http.stream import content_disposition


class SecurityAuditorController(http.Controller):
    @http.route("/octaverse_security/xlsx/<int:scan_id>", type="http", auth="user")
    def export_xlsx(self, scan_id, **kw):
        if not request.env.user.has_group("octaverse_security_auditor.group_security_auditor"):
            raise AccessError(request.env._("Only Security Auditors can export findings."))
        scan = request.env["security.scan"].browse(scan_id).exists()
        if not scan:
            return request.not_found()
        Finding = request.env["security.finding"]
        sel = lambda f, v: dict(Finding._fields[f]._description_selection(request.env)).get(v, v or "")  # noqa: E731
        buf = io.BytesIO()
        wb = xlsxwriter.Workbook(buf, {"in_memory": True})
        head = wb.add_format({"bold": True, "bg_color": "#1e293b", "font_color": "#ffffff", "font_name": "Arial"})
        cell = wb.add_format({"font_name": "Arial", "text_wrap": True, "valign": "top"})
        date = wb.add_format({"font_name": "Arial", "num_format": "yyyy-mm-dd", "valign": "top"})
        ws = wb.add_worksheet("Findings")
        cols = [("Severity", 10), ("Check", 9), ("Category", 22), ("Finding", 50), ("Status", 14), ("Owner", 18),
                ("Due", 11), ("First Seen", 11), ("Evidence", 70), ("How to Fix", 70), ("Accepted Until", 12)]
        for i, (h, w) in enumerate(cols):
            ws.write(0, i, h, head)
            ws.set_column(i, i, w)
        findings = Finding.search([], order="severity_rank, check_code, id")
        for r, f in enumerate(findings, 1):
            vals = [sel("severity", f.severity), f.check_code, sel("category", f.category), f.name,
                    sel("state", f.state), f.owner_id.name or "", f.due_date, f.first_seen and f.first_seen.date(),
                    f.evidence or "", f.remediation or "", f.accept_until]
            for c, v in enumerate(vals):
                if v and c in (6, 7, 10):
                    ws.write_datetime(r, c, datetime.datetime.combine(v, datetime.time()), date)
                else:
                    ws.write(r, c, v or "", cell)
        ws.autofilter(0, 0, max(len(findings), 1), len(cols) - 1)
        ws.freeze_panes(1, 0)
        ws2 = wb.add_worksheet("Checks")
        for i, (h, w) in enumerate([("Check", 9), ("Name", 50), ("Result", 16), ("Problems", 10), ("Note", 60)]):
            ws2.write(0, i, h, head)
            ws2.set_column(i, i, w)
        Result = request.env["security.scan.result"]
        for r, res in enumerate(scan.result_ids, 1):
            st = dict(Result._fields["status"]._description_selection(request.env)).get(res.status)
            for c, v in enumerate([res.check_code, res.check_name, st, res.count, res.note or ""]):
                ws2.write(r, c, v, cell)
        ws3 = wb.add_worksheet("Summary")
        ws3.set_column(0, 0, 26)
        rows = [("Database", request.env.cr.dbname), ("Scan date", str(scan.date)), ("Score", scan.score),
                ("Critical", scan.critical_count), ("High", scan.high_count), ("Medium", scan.medium_count),
                ("Low", scan.low_count), ("Checks run", scan.checks_run), ("Not checked", scan.checks_skipped)]
        for r, (k, v) in enumerate(rows):
            ws3.write(r, 0, k, head)
            ws3.write(r, 1, v, cell)
        wb.close()
        name = f"security-findings-{scan.date.strftime('%Y-%m-%d')}.xlsx"
        return request.make_response(buf.getvalue(), headers=[
            ("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            ("Content-Disposition", content_disposition(name))])
