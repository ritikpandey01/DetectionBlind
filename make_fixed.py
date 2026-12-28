"""Build improved copies of three SigmaHQ rules (authors and references are kept)."""
import uuid, yaml
from pathlib import Path

SRC = Path(__file__).parent / "sigma/rules/windows/process_creation"
SWITCH = r'''\s"?[-/–—―](ec|e(n(c(o(d(e(d(c(o(m(m(a(nd?)?)?)?)?)?)?)?)?)?)?)?)?)"?\s'''
IMG = [{"Image|endswith": ["\\powershell.exe", "\\pwsh.exe"]},
       {"OriginalFileName": ["PowerShell.EXE", "pwsh.dll"]}]

def payload(det, key):
    words = "|".join(s.strip() for s in det[key]["CommandLine|contains"])
    det[key] = {"CommandLine|re": rf'\s"?({words})'}

for name in ["base64_encoded_cmd", "base64_encoded_cmd_patterns", "encode"]:
    rule = yaml.safe_load((SRC / f"proc_creation_win_powershell_{name}.yml").read_text(encoding="utf-8"))
    det = rule["detection"]
    if name == "base64_encoded_cmd":
        payload(det, "selection_cli_content")
        det["selection_cli_enc"] = {"CommandLine|re|i": SWITCH}
        del det["filter_optional_remote_signed"]
        det["condition"] = "selection_img and (all of selection_cli_* or selection_standalone)"
    elif name == "base64_encoded_cmd_patterns":
        payload(det, "selection_encoded")
        det["selection_flags"] = {"CommandLine|re|i": SWITCH}
    else:
        det["selection_img"] = IMG
        det["selection"] = {"CommandLine|re|i": SWITCH}
        det["condition"] = "all of selection* and not 1 of filter_*"
    rule["related"] = [{"id": rule["id"], "type": "derived"}]
    rule["id"] = str(uuid.uuid5(uuid.NAMESPACE_URL, name))
    rule["title"] += " (modified)"
    rule["status"] = "experimental"
    Path(__file__).parent.joinpath(f"rules/fixed/{name}.yml").write_text(
        yaml.safe_dump(rule, sort_keys=False, allow_unicode=True, width=200), encoding="utf-8")
