import json

from odoo.addons.web.controllers.export import CSVExport, ExcelExport
from odoo.http import request


def _audit_export(data, file_format):
    try:
        params = json.loads(data)
        model = params.get("model")
        if model not in request.env:
            return
        Model = request.env[model]
        if not Model._audit_config("export"):
            return
        ids = params.get("ids")
        count = len(ids) if ids else Model.search_count(params.get("domain") or [])
        fields_ = [f.get("label") or f.get("name") for f in params.get("fields", [])]
        request.env["audit.log"]._log([{
            "model": model, "res_id": ids[0] if ids and len(ids) == 1 else 0,
            "res_name": request.env._("%(n)s records exported", n=count), "operation": "export",
            "record_count": count,
            "details": request.env._("Format: %(fmt)s\nFields: %(fields)s\nSelection: %(sel)s", fmt=file_format,
                                     fields=", ".join(fields_),
                                     sel=(request.env._("%s selected records", len(ids)) if ids
                                          else request.env._("all records matching %s", params.get("domain") or []))),
        }])
    except Exception:  # the export itself must never fail because of logging
        import logging
        logging.getLogger(__name__).exception("Could not log an export")


class AuditCSVExport(CSVExport):
    def base(self, data):
        response = super().base(data)
        _audit_export(data, "CSV")
        return response


class AuditExcelExport(ExcelExport):
    def base(self, data):
        response = super().base(data)
        _audit_export(data, "Excel")
        return response
