# Windows VM with Sysmon, run as Administrator: export process events to normal.jsonl.
# Use only on a machine where nothing malicious or test-related was run.
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} | ForEach-Object {
    $e = [ordered]@{ Channel = $_.LogName; EventID = 1 }
    ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $e[$_.Name] = $_.'#text' }
    $e | ConvertTo-Json -Compress
} | Set-Content "$PSScriptRoot\normal.jsonl" -Encoding UTF8
