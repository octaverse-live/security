from odoo import models


class IrActionsReport(models.Model):
    _inherit = "ir.actions.report"

    def _render_qweb_pdf(self, report_ref, res_ids=None, data=None):
        result = super()._render_qweb_pdf(report_ref, res_ids=res_ids, data=data)
        report = self._get_report(report_ref)
        if res_ids and report.model in self.env:
            Model = self.env[report.model]
            if Model._audit_config("print"):
                ids = [res_ids] if isinstance(res_ids, int) else list(res_ids)
                records = Model.sudo().browse(ids).exists()
                self.env["audit.log"]._log([{
                    "model": report.model, "res_id": rec.id, "res_name": rec.display_name, "operation": "print",
                    "record_count": 1, "details": self.env._("Printed: %s", report.name)} for rec in records])
        return result
