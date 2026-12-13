from odoo import _, models
from odoo.modules.module import get_module_path

from .. import static_scan
from .security_check import SkipCheck


class SecurityCheck(models.Model):
    _inherit = "security.check"

    def _code_findings(self):
        """Scan every installed module not published by Odoo S.A., once per scan."""
        cache = self.env.cr.cache
        if "octaverse_sec_code" not in cache:
            mods = self.env["ir.module.module"].search([("state", "=", "installed")])
            paths = [p for m in mods if self._is_custom(m.name) and (p := get_module_path(m.name, display_warning=False))]
            cache["octaverse_sec_code"] = (static_scan.scan_paths(paths) if paths else None, len(paths))
        return cache["octaverse_sec_code"]

    def _code_check(self, rule):
        res, n = self._code_findings()
        if res is None:
            raise SkipCheck(_("No custom modules are installed."))
        return [{"key": f"{f['file']}:{f['line']}", "location": f"{f['file']}:{f['line']}",
                 "name": f"{f['file']}:{f['line']}  {f['message']}"[:250],
                 "evidence": _("%(file)s, line %(line)s: %(msg)s.", file=f["file"], line=f["line"], msg=f["message"])}
                for f in res if f["rule"] == rule]

    def _check_cod_001(self):
        return self._code_check("COD-001")

    def _check_cod_002(self):
        return self._code_check("COD-002")

    def _check_cod_003(self):
        return self._code_check("COD-003")

    def _check_cod_004(self):
        return self._code_check("COD-004")

    def _check_cod_005(self):
        return self._code_check("COD-005")

    def _check_cod_006(self):
        return self._code_check("COD-006")
