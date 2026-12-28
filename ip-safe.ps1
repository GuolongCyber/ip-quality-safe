# IP Quality Safe online launcher for Windows PowerShell 5.1 and PowerShell 7.
# SPDX-License-Identifier: AGPL-3.0-only
# Only verified release bytes are passed to Python. No installation or policy changes.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $cli = @($args)
    if ($env:OS -ne 'Windows_NT') { throw 'On macOS or Linux, use ip-safe.sh.' }
    $curl = Join-Path ([Environment]::SystemDirectory) 'curl.exe'
    if (-not (Test-Path -LiteralPath $curl -PathType Leaf)) { throw 'System curl.exe 8.7 or later is required.' }
    $raw = 'https://raw.githubusercontent.com/GuolongCyber/ip-quality-safe/d337927f00dd99c2d377a22f773d35a43b723499/ip-safe.py'
    $scriptHash = 'ed9a72e0e65ff6dfc10d83308c67ee6f25d7030592e21cc1dd506c6c3e2c6e51'
    $bundle = 'https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.1.0/ip-safe-windows-x64.zip'
    $bundleHash = 'cdc1d94f8600199ed447e0cc2d8d3c78a18d366822e745d20c3d8d32f7672a1e'
    $forcePortable = $cli -ccontains '--portable'
    $cli = @($cli | Where-Object { $_ -cne '--portable' })
    if ($cli.Count -eq 0) { $cli = @('--menu') }

    # The initial GitHub download uses the shell's network. If the caller
    # specifies -x, also require it for the launcher payload download.
    $network = @()
    $proxyUrl = $null
    for ($i = 0; $i -lt $cli.Count; $i++) {
        $word = [string]$cli[$i]
        $proxyValue = $null
        if ($word -ceq '-x' -or $word -ceq '--proxy') {
            if (++$i -ge $cli.Count) { throw 'Missing proxy address.' }
            $proxyValue = [string]$cli[$i]
        } elseif ($word -cmatch '^--proxy=(.*)$' -or $word -cmatch '^-x(.+)$') {
            $proxyValue = $Matches[1]
        }
        if ($null -ne $proxyValue) {
            if ($null -ne $proxyUrl -or $proxyValue -cnotmatch '\A(https?|socks5h?)://(localhost|[0-9.]+|\[[0-9a-fA-F:]+\]):([0-9]{1,5})\z') {
                throw 'Expected a single proxy URL with an IP and port, without credentials.'
            }
            $scheme = $Matches[1]
            $node = $Matches[2]
            $port = [int]$Matches[3]
            if ($port -lt 1 -or $port -gt 65535) { throw 'Invalid proxy port.' }
            if ($scheme -eq 'socks5') { $scheme = 'socks5h' }
            if ($node -eq 'localhost') { $node = '127.0.0.1' }
            $literal = $node.Trim([char[]]'[]')
            $addr = $null
            if (-not [Net.IPAddress]::TryParse($literal, [ref]$addr)) { throw 'Invalid proxy IP.' }
            if ($node[0] -ne '[' -and $addr.ToString() -cne $literal) { throw 'Use an IPv4 or bracketed IPv6 address.' }
            if ($addr.Equals([Net.IPAddress]::Any) -or $addr.Equals([Net.IPAddress]::IPv6Any) -or $addr.IsIPv6Multicast -or
                ($addr.GetAddressBytes().Length -eq 4 -and ($addr.GetAddressBytes()[0] -band 240) -eq 224)) {
                throw 'Invalid proxy address.'
            }
            $proxyUrl = '{0}://{1}:{2}' -f $scheme,$node,$port
        }
    }
    if ($proxyUrl) {
        if ($cli -ccontains '--direct') { throw 'Choose either --direct or -x.' }
        $network = @('--proxy', $proxyUrl, '--noproxy', 'never-bypass.invalid')
    }

    function Get-VerifiedPayload([string]$Uri, [string]$Path, [string]$Digest, [int]$Limit) {
        & $curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 4 -fsL --connect-timeout 12 --max-time 900 --max-filesize $Limit @network --output $Path --url $Uri
        if ($LASTEXITCODE -ne 0) { throw 'Could not download from GitHub. No alternate network path was tried.' }
        if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Digest) {
            throw 'SHA-256 mismatch. Execution stopped.'
        }
    }

    $engine = $null
    $prefix = @()
    if (-not $forcePortable) {
        $candidates = @(
            (Join-Path ([Environment]::GetFolderPath('Windows')) 'py.exe'),
            (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\Python\Launcher\py.exe')
        )
        foreach ($kind in @('py.exe','python.exe')) {
            $candidates += @(Get-Command $kind -CommandType Application -All -ErrorAction SilentlyContinue |
                Where-Object { $_.Source -notmatch '\\WindowsApps\\' } | ForEach-Object { $_.Source })
        }
        foreach ($candidate in ($candidates | Select-Object -Unique)) {
            if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
            $probe = @()
            if ([IO.Path]::GetFileName($candidate) -ieq 'py.exe') { $probe = @('-3') }
            try {
                & $candidate @probe -I -S -B -X utf8 -c 'import sys,ctypes,html,ipaddress;sys.exit(0 if sys.version_info >= (3,9) else 1)' 2>$null
                if ($LASTEXITCODE -eq 0) {
                    $engine = $candidate
                    $prefix = $probe
                    break
                }
            } catch { continue }
        }
    }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('ip-quality-safe-' + [Guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $tmp
    try {
        if ($engine) {
            $program = Join-Path $tmp 'ip-safe.py'
            Get-VerifiedPayload $raw $program $scriptHash 200000
        } else {
            if (-not [Environment]::Is64BitOperatingSystem) { throw 'Install Python 3.9+ or use Windows x64.' }
            Write-Host 'Downloading verified Windows x64 portable runtime (12 MB) ...'
            $zipPath = Join-Path $tmp 'portable.zip'
            Get-VerifiedPayload $bundle $zipPath $bundleHash 16000000
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            [IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $tmp)
            $program = Join-Path $tmp 'IP-Quality-Safe\ip-safe.py'
            $engine = Join-Path $tmp 'IP-Quality-Safe\runtime\python.exe'
            if ((Get-FileHash -LiteralPath $program -Algorithm SHA256).Hash -ine $scriptHash) { throw 'Invalid bundled script.' }
        }
        & $engine @prefix -I -S -B -X utf8 $program @cli
        $code = $LASTEXITCODE
    } finally {
        Remove-Item -LiteralPath $tmp -Force -Recurse -ErrorAction Stop
    }
    $global:LASTEXITCODE = $code
} @args
