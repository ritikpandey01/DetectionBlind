"""Attack variants and normal commands. Single source for ruletest.py and verify.ps1."""
import base64

# Harmless. Starts with "JAB" (a variable assignment), which the SigmaHQ rules look for.
PAYLOAD = base64.b64encode("$a='ruletest-ok';Write-Output $a".encode("utf-16le")).decode()
EN, EM, BAR = "\u2013", "\u2014", "\u2015"

def variants():
    """name -> (arguments, renamed_exe)"""
    switches = {
        "full": "-EncodedCommand", "enc": "-enc", "e": "-e", "en": "-en", "ec": "-ec",
        "enco": "-enco", "encoded": "-encoded", "mixed case": "-eNc", "upper": "-ENC",
        "slash": "/enc", "en dash": EN + "enc", "em dash": EM + "enc", "bar": BAR + "enc",
        "quoted switch": '"-enc"',
    }
    out = {n: (f"{s} {PAYLOAD}", False) for n, s in switches.items()}
    out["quoted payload"] = (f'-enc "{PAYLOAD}"', False)
    out["double space"] = (f"-enc  {PAYLOAD}", False)
    out["extra flags"] = (f"-nop -w hidden -enc {PAYLOAD}", False)
    out["remotesigned"] = (f"-ExecutionPolicy remotesigned -enc {PAYLOAD}", False)
    out["renamed exe"] = (f"-enc {PAYLOAD}", True)
    return out

NORMAL = [
    r"-File C:\scripts\backup.ps1", r"-ExecutionPolicy Bypass -File C:\scripts\deploy.ps1",
    r"-ExecutionPolicy RemoteSigned -File C:\it\inventory.ps1", "-NoProfile -Command Get-Date",
    "-Command Get-Service", "-NoExit -Command cd C:\\work", "-Command Get-Content a.txt -Encoding UTF8",
    r"-Command Export-Csv out.csv -Encoding ASCII", "-NonInteractive -Command Get-Process",
    "-ep bypass -File build.ps1", "-ExecutionPolicy Restricted -Command $env:PATH",
    "-Command Get-EventLog -LogName System -EntryType Error", r"-Command & 'C:\tools\e-report.ps1'",
    "-Command Invoke-WebRequest https://example.com -OutFile page.html",
    "-version 5.1 -Command $PSVersionTable", "-EP Bypass -NoLogo -File env-setup.ps1",
]
