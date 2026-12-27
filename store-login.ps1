# Puts the access point login (ssh_login.json) and SNMP community (config.json) into Google Secret
# Manager as aeromon-ssh-login, without showing them. Run once, from this folder's machine.
param([string]$Project = 'genuine-ether-190515')

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$login = Get-Content (Join-Path $PSScriptRoot 'ssh_login.json') -Raw | ConvertFrom-Json
$community = (Get-Content (Join-Path $PSScriptRoot 'config.json') -Raw | ConvertFrom-Json).community
if (-not ($login.username -and $login.password -and $community)) { throw 'ssh_login.json or config.json is incomplete.' }

$file = Join-Path ([IO.Path]::GetTempPath()) "$([guid]::NewGuid()).json"
try {
    [ordered]@{username = $login.username; password = $login.password; community = $community} |
        ConvertTo-Json -Compress | Set-Content $file -NoNewline
    gcloud secrets create aeromon-ssh-login --project $Project --replication-policy automatic --data-file $file
} finally {
    Remove-Item $file -ErrorAction SilentlyContinue
}
