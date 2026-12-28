# Windows TEST VM only. Runs each harmless variant and writes verified.json.
$exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$copy = Join-Path $env:TEMP 'notes.exe'
Copy-Item $exe $copy -Force
$result = [ordered]@{}
$cases = Get-Content "$PSScriptRoot\variants.json" -Raw -Encoding UTF8 | ConvertFrom-Json
foreach ($c in $cases) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = if ($c.renamed) { $copy } else { $exe }
    $info.Arguments = $c.args
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.RedirectStandardInput = $true
    $p = [Diagnostics.Process]::Start($info)
    $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEndAsync()
    $null = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit(15000)) { $p.Kill() }
    $result[$c.name] = [bool]($out.Result -match 'ruletest-ok')
    "{0,-6} {1}" -f $(if ($result[$c.name]) { 'works' } else { 'FAILS' }), $c.name
}
$result | ConvertTo-Json | Set-Content "$PSScriptRoot\verified.json"
Remove-Item $copy
