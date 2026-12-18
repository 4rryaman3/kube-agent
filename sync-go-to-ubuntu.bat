@echo off
setlocal DisableDelayedExpansion
set "KUBE_SYNC_SCRIPT=%~f0"
set "KUBE_SYNC_REMOTE=%~1"
set "KUBE_SYNC_PORT=%~2"
if not "%~3"=="" (
    echo Usage: %~nx0 user@ubuntu-host [ssh-port]
    exit /b 2
)
powershell.exe -NoLogo -NoProfile -Command "$lines = Get-Content -LiteralPath $env:KUBE_SYNC_SCRIPT; $start = [Array]::IndexOf($lines, '# BEGIN POWERSHELL'); & ([scriptblock]::Create(($lines[($start + 1)..($lines.Count - 1)] -join [Environment]::NewLine)))"
exit /b %errorlevel%
# BEGIN POWERSHELL
$ErrorActionPreference = 'Stop'
$remote = $env:KUBE_SYNC_REMOTE
$port = $env:KUBE_SYNC_PORT
$archiveOnly = $remote -eq '--check'
if (!$remote -or $remote -in @('-h', '--help', '/?')) {
    Write-Host 'Usage: sync-go-to-ubuntu.bat user@ubuntu-host [ssh-port]'
    Write-Host '       sync-go-to-ubuntu.bat --check'
    exit 0
}

$localStage = $null
$remoteStage = $null
$exitCode = 1
try {
    if (!$archiveOnly -and $remote -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9.-]*$') {
        throw 'Use user@ubuntu-host with a DNS name or IPv4 address.'
    }
    if (!$port) { $port = '22' }
    if ($port -notmatch '^\d{1,5}$' -or [int]$port -lt 1 -or [int]$port -gt 65535) {
        throw 'The SSH port must be between 1 and 65535.'
    }

    Get-Command tar.exe -ErrorAction Stop | Out-Null
    if (!$archiveOnly) {
        Get-Command ssh.exe, scp.exe -ErrorAction Stop | Out-Null
    }
    $source = Join-Path (Split-Path -Parent $env:KUBE_SYNC_SCRIPT) 'go'
    $items = @('api', 'cmd', 'internal', 'go.mod', 'README.md',
               'deploy/Dockerfile', 'deploy/gateway.yaml', 'deploy/agent.yaml', 'deploy/gateway.env.example')
    foreach ($item in $items) {
        if (!(Test-Path -LiteralPath (Join-Path $source $item))) {
            throw "Missing source path: $item"
        }
    }
    if (Test-Path -LiteralPath (Join-Path $source 'go.sum') -PathType Leaf) {
        $items += 'go.sum'
    }

    $localStage = Join-Path ([IO.Path]::GetTempPath()) ('securden-kube-go-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $localStage | Out-Null
    $archive = Join-Path $localStage 'go-source.tar.gz'
    & tar.exe -czf $archive --exclude '.git' --exclude '.env' --exclude '.env.*' --exclude '*.key' --exclude '*.pem' --exclude '*.crt' -C $source @items
    if ($LASTEXITCODE -ne 0) { throw 'Creating the source archive failed.' }
    $contents = @(& tar.exe -tzf $archive)
    if ($LASTEXITCODE -ne 0 -or @('go.mod', 'deploy/Dockerfile', 'cmd/agent/main.go', 'cmd/gateway/main.go').Where({ $_ -notin $contents }).Count) {
        throw 'The source archive is incomplete.'
    }
    $hashAlgorithm = [Security.Cryptography.SHA256]::Create()
    $archiveStream = [IO.File]::OpenRead($archive)
    try {
        $checksum = [BitConverter]::ToString($hashAlgorithm.ComputeHash($archiveStream)).Replace('-', '').ToLowerInvariant()
    } finally {
        $archiveStream.Dispose()
        $hashAlgorithm.Dispose()
    }

    if ($archiveOnly) {
        Write-Host "Source archive verified ($($contents.Count) entries)."
        $exitCode = 0
    } else {
        $installer = @'
#!/usr/bin/env bash
set -Eeuo pipefail

archive=$1
checksum=$2
target=/opt/securden-kube-gateway
backup=""
work=""

cleanup() {
    local status=$?
    trap - EXIT
    if [[ $status -ne 0 && -n $backup && ! -e $target ]]; then
        if ! mv -T -- "$backup" "$target"; then
            printf 'Automatic restore failed. Previous source is at %s\n' "$backup" >&2
        fi
    fi
    if [[ -n $work ]]; then
        rm -rf -- "$work"
    fi
    exit "$status"
}
trap cleanup EXIT

exec 9>/opt/.securden-kube-gateway-sync.lock
flock -n 9 || { echo 'Another gateway source transfer is running.' >&2; exit 1; }
if [[ -L $target || ( -e $target && ! -d $target ) ]]; then
    echo "Expected a regular source directory at $target" >&2
    exit 1
fi
printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check --status
work=$(mktemp -d /opt/.securden-kube-gateway-sync.XXXXXXXX)
mkdir -- "$work/payload" "$work/source"
tar --extract --gzip --file="$archive" --directory="$work/payload" --no-same-owner --no-same-permissions
for file in go.mod cmd/agent/main.go cmd/gateway/main.go deploy/Dockerfile; do
    test -f "$work/payload/$file"
done

if [[ -d $target ]]; then
    cp -a -- "$target/." "$work/source/"
    chmod --reference="$target" "$work/source"
    chown --reference="$target" "$work/source"
else
    chmod 0755 "$work/source"
fi
for directory in api cmd internal; do
    rm -rf -- "$work/source/$directory"
    mv -T -- "$work/payload/$directory" "$work/source/$directory"
done
for file in go.mod README.md; do
    rm -f -- "$work/source/$file"
    mv -T -- "$work/payload/$file" "$work/source/$file"
done
rm -f -- "$work/source/go.sum"
if [[ -f $work/payload/go.sum ]]; then
    mv -T -- "$work/payload/go.sum" "$work/source/go.sum"
fi
if [[ -L $work/source/deploy ]]; then
    echo 'The existing deploy directory is a symlink. Transfer stopped.' >&2
    exit 1
fi
mkdir -p -- "$work/source/deploy"
for file in "$work/payload"/deploy/*; do
    name=${file##*/}
    rm -f -- "$work/source/deploy/$name"
    mv -T -- "$file" "$work/source/deploy/$name"
done

if [[ -d $target ]]; then
    backup="$target.backup.$(date -u +%Y%m%dT%H%M%SZ).${work##*.}"
    mv -T -- "$target" "$backup"
fi
mv -T -- "$work/source" "$target"
printf 'Go source installed at %s\n' "$target"
if [[ -n $backup ]]; then
    printf 'Previous source retained at %s\n' "$backup"
fi
'@
        $installerPath = Join-Path $localStage 'install-go-source.sh'
        [IO.File]::WriteAllText($installerPath, ($installer -replace "`r`n", "`n") + "`n", [Text.UTF8Encoding]::new($false))
        $sshOptions = @('-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3')
        $stageOutput = @(& ssh.exe @sshOptions -p $port $remote 'mktemp -d /tmp/securden-kube-go.XXXXXXXX')
        if ($LASTEXITCODE -ne 0 -or !$stageOutput.Count -or $stageOutput[-1].Trim() -notmatch '^/tmp/securden-kube-go\.[A-Za-z0-9]{8}$') {
            throw 'Could not create a staging directory on Ubuntu.'
        }
        $remoteStage = $stageOutput[-1].Trim()
        & scp.exe @sshOptions -P $port $archive $installerPath "${remote}:${remoteStage}/"
        if ($LASTEXITCODE -ne 0) { throw 'The upload failed.' }
        Write-Host 'Verifying and installing source on Ubuntu. sudo may request your password.'
        & ssh.exe @sshOptions -tt -p $port $remote "sudo bash '$remoteStage/install-go-source.sh' '$remoteStage/go-source.tar.gz' '$checksum'"
        if ($LASTEXITCODE -ne 0) { throw 'Ubuntu did not confirm the source update. See the output above.' }
        $exitCode = 0
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
} finally {
    if ($remoteStage) {
        & ssh.exe @sshOptions -p $port $remote "rm -f -- '$remoteStage/go-source.tar.gz' '$remoteStage/install-go-source.sh' && rmdir -- '$remoteStage'"
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not remove Ubuntu staging directory $remoteStage." }
    }
    if ($localStage -and (Test-Path -LiteralPath $localStage)) {
        $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
        $resolvedStage = (Resolve-Path -LiteralPath $localStage).ProviderPath
        if ($resolvedStage.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) {
            Remove-Item -LiteralPath $resolvedStage -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
exit $exitCode
