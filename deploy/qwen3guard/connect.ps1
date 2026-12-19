[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-f]{64}$')]
    [string]$PublicKey,
    [string]$SshAlias = $env:SUB2API_SSH_ALIAS,
    [string]$SshTool = (Join-Path $HOME '.codex/tools/ssh-standard-deploy/ssh_tool.py')
)
$ErrorActionPreference = 'Stop'
if ($SshAlias -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\z') {
    throw '请通过 -SshAlias 或 SUB2API_SSH_ALIAS 指定本机 SSH 别名。'
}
if (-not (Test-Path -LiteralPath $SshTool -PathType Leaf)) { throw '请通过 -SshTool 指定 ssh_tool.py 路径。' }
$lookup = @'
import json, paramiko, pathlib, sys
config = paramiko.SSHConfig.from_text((pathlib.Path.home()/'.ssh'/'config').read_text(encoding='utf-8-sig'))
alias = sys.argv[1]
if alias not in config.get_hostnames():
    sys.exit('Unknown SSH host alias')
host = config.lookup(alias)
print(json.dumps([host['hostname'], int(host.get('port', 22)), host['user'], host['identityfile'][0]]))
'@
$profileJson = py -3.10 -X utf8 -c $lookup $SshAlias
if ($LASTEXITCODE -ne 0) { throw '无法读取本机 SSH 别名。' }
$server, $port, $user, $identity = $profileJson | ConvertFrom-Json
if (-not $server -or $port -lt 1 -or $port -gt 65535 -or $user -cne 'root' -or -not (Test-Path -LiteralPath $identity -PathType Leaf)) {
    throw '请检查 SSH 的 HostName、Port、User 和 IdentityFile。'
}
$scriptPath = Join-Path $PSScriptRoot 'connect.sh'
py -3.10 $SshTool script --host $server --port $port --user $user --key-file $identity --script $scriptPath --args $PublicKey.ToLowerInvariant()
if ($LASTEXITCODE -ne 0) { throw '配对或审计启用未通过，请检查会话日志和配置版本。' }
