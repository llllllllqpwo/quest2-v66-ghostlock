<#
.SYNOPSIS
  Quest 2 v66 headless-root deployment / check script.

.DESCRIPTION
  Deploys the already-verified headless boot chain:
    Termux:Boot -> local adb -> gl_v66 kernel exploit -> rootd
    -> Magisk (su + modules + Zygisk native bridge)
    -> post_root_boot.sh -> guarded automatic zygote restart.

  This script does NOT run the kernel exploit and does NOT reboot the device.
  Deploy requires the device to already have working root (su -c id -> uid=0).
  On a completely fresh device, bootstrap root first with the historical
  Run-GhostLockV66.ps1 -Mode Run flow, then run this script in Deploy mode.

  Modes:
    Check  : read-only verification of packages, files, hashes and keys.
    Deploy : idempotent push/install of scripts, APK, module, Termux files.

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Setup-HeadlessRoot.ps1 -Mode Check

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Setup-HeadlessRoot.ps1 -Mode Deploy
#>
param(
  [ValidateSet('Check','Deploy')]
  [string]$Mode = 'Check',
  [string]$Serial = 'YOUR_DEVICE_SERIAL',
  [string]$Adb = 'C:\platform-tools\adb.exe',
  [switch]$InstallMissingApps
)

$ErrorActionPreference = 'Continue'
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:AdbPath = $Adb
$script:SerialNo = $Serial
$script:RootDir = $PSScriptRoot
$script:HeadlessDir = Join-Path $RootDir 'headless'
$script:FailCount = 0
$script:WarnCount = 0

function Say([string]$m) { Write-Host $m }

function Pass([string]$m) { Write-Host ("[PASS] " + $m) }
function Warn([string]$m) { $script:WarnCount++; Write-Host ("[WARN] " + $m) }
function Fail([string]$m) { $script:FailCount++; Write-Host ("[FAIL] " + $m) }

function Invoke-Sh([string]$cmd) {
  $out = & $script:AdbPath -s $script:SerialNo shell $cmd 2>&1
  $code = $LASTEXITCODE
  $text = (($out | ForEach-Object { [string]$_ }) -join "`n").Trim()
  return New-Object PSObject -Property @{ Text = $text; Code = $code }
}

function Invoke-Su([string]$cmd) {
  return Invoke-Sh ("su -c '" + $cmd + "'")
}

function Get-LocalHash([string]$path) {
  return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-RemoteHash([string]$remote, [bool]$needRoot = $false) {
  $r = if ($needRoot) { Invoke-Su ("sha256sum '" + $remote + "' 2>/dev/null") } else { Invoke-Sh ("sha256sum '" + $remote + "' 2>/dev/null") }
  if ($r.Code -ne 0 -or -not $r.Text) { return '' }
  return ($r.Text -split '\s+')[0].ToLowerInvariant()
}

function Test-Package([string]$pkg) {
  $r = Invoke-Sh ("pm list packages " + $pkg)
  $want = 'package:' + $pkg
  foreach ($line in ($r.Text -split "`n")) {
    if ($line.Trim() -eq $want) { return $true }
  }
  return $false
}

function Test-Online {
  $r = Invoke-Sh 'echo ONLINE'
  return ($r.Code -eq 0 -and $r.Text -match 'ONLINE')
}

function Test-Root {
  $r = Invoke-Su 'id'
  return ($r.Text -match 'uid=0\(root\)')
}

function Write-TempScript([string]$name, [string]$content) {
  $p = Join-Path $env:TEMP $name
  $c = $content -replace "`r`n", "`n"
  [System.IO.File]::WriteAllText($p, $c, $script:Utf8NoBom)
  return $p
}

function Push-RemoteFile([string]$remoteDir, [string]$localPath, [string]$remoteName) {
  $remote = ($remoteDir.TrimEnd('/') + '/' + $remoteName)
  $o = & $script:AdbPath -s $script:SerialNo push $localPath $remote 2>&1
  if ($LASTEXITCODE -ne 0) { throw ("adb push failed: " + ($o -join ' ')) }
}

$files = @(
  @{ Local = (Join-Path $RootDir 'exploit_gl_v66'); Remote = '/data/local/tmp/gl_v66'; Mode = '755'; Label = 'exploit gl_v66' },
  @{ Local = (Join-Path $HeadlessDir 'magisk_boot.sh'); Remote = '/data/local/tmp/magisk_boot.sh'; Mode = '755'; Label = 'magisk_boot.sh' },
  @{ Local = (Join-Path $HeadlessDir 'post_root_boot.sh'); Remote = '/data/local/tmp/post_root_boot.sh'; Mode = '755'; Label = 'post_root_boot.sh' },
  @{ Local = (Join-Path $HeadlessDir 'magisk.apk'); Remote = '/data/local/tmp/magisk.apk'; Mode = '644'; Label = 'magisk.apk' },
  @{ Local = (Join-Path $HeadlessDir '10-autoroot.sh'); Remote = '/data/local/tmp/setup_termux/10-autoroot.sh'; Mode = '644'; Label = '10-autoroot.sh' },
  @{ Local = (Join-Path $HeadlessDir 'termux_adbkey'); Remote = '/data/local/tmp/setup_termux/adbkey'; Mode = '644'; Label = 'termux adbkey' },
  @{ Local = (Join-Path $HeadlessDir 'termux_adbkey.pub'); Remote = '/data/local/tmp/setup_termux/adbkey.pub'; Mode = '644'; Label = 'termux adbkey.pub' }
)

$selftestProp = "id=selftest`nname=V66 Boot Selftest`nversion=1.0`nversionCode=1`nauthor=v66`ndescription=Logs post-fs-data and service execution to /data/local/tmp`n"
$selftestPost = "#!/system/bin/sh`necho `"post-fs-data `$(date) uid=`$(id -u) ctx=`$(cat /proc/self/attr/current)`" >> /data/local/tmp/module_post_fs_data.log`n"
$selftestService = "#!/system/bin/sh`necho `"service `$(date) uid=`$(id -u) ctx=`$(cat /proc/self/attr/current)`" >> /data/local/tmp/module_service.log`n"

# ---------------------------------------------------------------------------
# Common environment checks
# ---------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $Adb)) {
  Write-Host ("[FAIL] adb not found: " + $Adb)
  exit 1
}

# The repo does not ship an adb key pair: generate one locally on first Deploy.
$keyPriv = Join-Path $HeadlessDir 'termux_adbkey'
$keyPub = $keyPriv + '.pub'
if (-not (Test-Path -LiteralPath $keyPriv) -or -not (Test-Path -LiteralPath $keyPub)) {
  if ($Mode -eq 'Deploy') {
    Say '--- generate Termux adb key pair (adb keygen)'
    $kg = & $script:AdbPath keygen $keyPriv 2>&1
    if (-not (Test-Path -LiteralPath $keyPriv) -or -not (Test-Path -LiteralPath $keyPub)) {
      Write-Host ("[FAIL] could not generate adb key pair: " + ($kg -join ' '))
      exit 1
    }
    Pass ('generated ' + $keyPriv + ' (+ .pub)')
  } else {
    Write-Host ('[FAIL] missing Termux adb key pair: run -Mode Deploy once to generate it (adb keygen ' + $keyPriv + ')')
    exit 1
  }
}

foreach ($f in $files) {
  if (-not (Test-Path -LiteralPath $f.Local)) {
    Write-Host ("[FAIL] missing local file: " + $f.Local)
    exit 1
  }
}

if (-not (Test-Online)) {
  Write-Host ("[FAIL] device " + $Serial + " is not online via adb")
  exit 1
}

$bootId = (Invoke-Sh 'cat /proc/sys/kernel/random/boot_id').Text
$bootReason = (Invoke-Sh 'getprop ro.boot.bootreason').Text
$adbPort = (Invoke-Sh 'getprop persist.adb.tcp.port').Text
$nativeBridge = (Invoke-Sh 'getprop ro.dalvik.vm.native.bridge').Text
Say ("device serial = " + $Serial)
Say ("boot_id       = " + $bootId)
Say ("bootreason    = " + $bootReason)
Say ("adb tcp port  = " + $adbPort)
Say ("nativebridge  = " + $nativeBridge)

$hasRoot = Test-Root
if ($hasRoot) { Pass 'root available (su -c id = uid=0)' } else { Warn 'root not currently available (su -c id failed); Deploy requires root' }

# ---------------------------------------------------------------------------
# Mode: Check (read-only)
# ---------------------------------------------------------------------------
if ($Mode -eq 'Check') {
  Say '--- packages'
  foreach ($p in @('com.termux','com.termux.boot','com.singularity.magisk')) {
    if (Test-Package $p) { Pass ("package " + $p) } else { Fail ("package missing: " + $p) }
  }

  Say '--- device files'
  foreach ($f in $files) {
    if ($f.Remote -like '/data/local/tmp/setup_termux/*') { continue }
    $lh = Get-LocalHash $f.Local
    $rh = Get-RemoteHash $f.Remote $false
    if (-not $rh) { Fail ("missing " + $f.Remote) }
    elseif ($rh -eq $lh) { Pass ("hash ok " + $f.Remote + " (" + $f.Label + ")") }
    else { Fail ("hash mismatch " + $f.Remote + " local=" + $lh + " remote=" + $rh) }
  }

  Say '--- Termux boot / adb key files'
  $t = Invoke-Sh "run-as com.termux sh -c 'test -x files/home/.termux/boot/10-autoroot.sh && echo TBOOT_OK; test -f files/home/.android/adbkey && echo TKEY_OK; test -f files/home/.android/adbkey.pub && echo TPUB_OK'"
  if ($t.Text -match 'TBOOT_OK') { Pass 'Termux:Boot 10-autoroot.sh present and executable' } else { Fail 'Termux:Boot 10-autoroot.sh missing' }
  if ($t.Text -match 'TKEY_OK') { Pass 'Termux adbkey present' } else { Fail 'Termux adbkey missing' }
  if ($t.Text -match 'TPUB_OK') { Pass 'Termux adbkey.pub present' } else { Fail 'Termux adbkey.pub missing' }

  $pubPath = Join-Path $HeadlessDir 'termux_adbkey.pub'
  $pubLine = ([System.IO.File]::ReadAllText($pubPath) -replace "`r`n", "`n").Trim()
  $pubToken = ($pubLine -split '\s+')[0]
  if ($hasRoot) {
    $ak = Invoke-Su ("grep -c '" + $pubToken + "' /data/misc/adb/adb_keys 2>/dev/null")
    if ($ak.Text -match '^[1-9]') { Pass 'Termux public key present in /data/misc/adb/adb_keys' } else { Fail 'Termux public key missing from /data/misc/adb/adb_keys' }
    $st = Invoke-Su 'ls /data/adb/modules/selftest/module.prop /data/adb/modules/selftest/post-fs-data.sh /data/adb/modules/selftest/service.sh 2>/dev/null | wc -l'
    if ($st.Text.Trim() -eq '3') { Pass 'Magisk selftest module files present' } else { Fail 'Magisk selftest module files incomplete' }
  } else {
    Warn 'skip /data/misc/adb/adb_keys and /data/adb/modules/selftest checks (no root)'
  }

  Say '--- runtime state'
  $status = Invoke-Su 'cat /data/local/tmp/headless_status.txt 2>/dev/null'
  if ($status.Text -match 'zygote_auto=') {
    $autoVal = (($status.Text -split "`n") | Where-Object { $_ -match '^zygote_auto=' } | Select-Object -First 1)
    if ($autoVal -eq 'zygote_auto=restarted') { Pass ('last boot auto zygisk: ' + $autoVal) } else { Warn ('last boot auto zygisk: ' + $autoVal) }
  } else { Warn 'current-boot headless_status.txt not found yet' }
  $maps = Invoke-Su 'grep -c libzygisk /proc/$(pidof zygote64)/maps 2>/dev/null'
  if ($maps.Text -match '^[1-9]') { Pass 'current zygote64 maps contains libzygisk' } else { Warn 'current zygote64 maps has no libzygisk yet' }
  if ($adbPort -eq '5555') { Pass 'persist.adb.tcp.port=5555' } else { Warn ('persist.adb.tcp.port=' + $adbPort + ' (expected 5555)') }
  if ($nativeBridge -eq 'libzygisk.so') { Pass 'nativebridge=libzygisk.so' } else { Warn ('nativebridge=' + $nativeBridge) }

  Say ''
  Say ("CHECK RESULT: fail=" + $script:FailCount + " warn=" + $script:WarnCount)
  if ($script:FailCount -gt 0) { exit 1 } else { exit 0 }
}

# ---------------------------------------------------------------------------
# Mode: Deploy
# ---------------------------------------------------------------------------
if (-not $hasRoot) {
  Write-Host '[FAIL] Deploy requires an already-rooted boot (su -c id must return uid=0).'
  Write-Host '       Bootstrap the first root with Run-GhostLockV66.ps1 -Mode Run, then rerun Deploy.'
  exit 1
}

Say '--- packages'
$packages = @(
  @{ Pkg = 'com.termux'; Apk = (Join-Path $HeadlessDir 'termux.apk') },
  @{ Pkg = 'com.termux.boot'; Apk = (Join-Path $HeadlessDir 'termux-boot.apk') },
  @{ Pkg = 'com.singularity.magisk'; Apk = (Join-Path $HeadlessDir 'magisk.apk') }
)
foreach ($p in $packages) {
  if (Test-Package $p.Pkg) { Pass ("package present: " + $p.Pkg); continue }
  if (-not $InstallMissingApps) {
    Write-Host ("[FAIL] package missing: " + $p.Pkg + " (rerun with -InstallMissingApps to install " + $p.Apk + ")")
    exit 1
  }
  Say ("installing " + $p.Pkg)
  $io = & $script:AdbPath -s $script:SerialNo install -r -g $p.Apk 2>&1
  if ($LASTEXITCODE -ne 0) {
    Write-Host ("[FAIL] install failed: " + $p.Pkg + " -> " + ($io -join ' '))
    exit 1
  }
  Pass ("installed " + $p.Pkg)
}

Say '--- push device files (content-addressed / idempotent)'
foreach ($f in $files) {
  if ($f.Remote -like '/data/local/tmp/setup_termux/*') { continue }
  $lh = Get-LocalHash $f.Local
  $rh = Get-RemoteHash $f.Remote $false
  if ($rh -eq $lh) {
    $m = Invoke-Sh ("chmod " + $f.Mode + " '" + $f.Remote + "'")
    Pass ("unchanged " + $f.Remote)
    continue
  }
  $tmpRemote = $f.Remote + '.setupnew'
  Say ("pushing " + $f.Label + " -> " + $f.Remote)
  $o = & $script:AdbPath -s $script:SerialNo push $f.Local $tmpRemote 2>&1
  if ($LASTEXITCODE -ne 0) { Write-Host ("[FAIL] push failed: " + $f.Remote + " -> " + ($o -join ' ')); exit 1 }
  $m = Invoke-Sh ("chmod " + $f.Mode + " '" + $tmpRemote + "'; mv -f '" + $tmpRemote + "' '" + $f.Remote + "'")
  if ($m.Code -ne 0) { Write-Host ("[FAIL] install/move failed: " + $f.Remote + " -> " + $m.Text); exit 1 }
  $rh2 = Get-RemoteHash $f.Remote $false
  if ($rh2 -ne $lh) { Write-Host ("[FAIL] post-push hash mismatch: " + $f.Remote); exit 1 }
  Pass ("deployed " + $f.Remote)
}

Say '--- Termux:Boot script and Termux adb key'
$stage = '/data/local/tmp/setup_termux'
$r = Invoke-Sh ("rm -rf " + $stage + "; mkdir -p " + $stage + "; chmod 755 " + $stage)
foreach ($f in $files) {
  if ($f.Remote -notlike '/data/local/tmp/setup_termux/*') { continue }
  $name = Split-Path $f.Remote -Leaf
  $o = & $script:AdbPath -s $script:SerialNo push $f.Local ($stage + '/' + $name) 2>&1
  if ($LASTEXITCODE -ne 0) { Write-Host ("[FAIL] push failed: " + $f.Label + " -> " + ($o -join ' ')); exit 1 }
  Invoke-Sh ("chmod 644 " + $stage + "/" + $name) | Out-Null
}
$termuxCopy = "run-as com.termux sh -c 'mkdir -p files/home/.termux/boot files/home/.android && cp $stage/10-autoroot.sh files/home/.termux/boot/10-autoroot.sh && chmod 755 files/home/.termux/boot/10-autoroot.sh && cp $stage/adbkey files/home/.android/adbkey && chmod 600 files/home/.android/adbkey && cp $stage/adbkey.pub files/home/.android/adbkey.pub && chmod 644 files/home/.android/adbkey.pub && echo TERMUX_COPY_OK'"
$tc = Invoke-Sh $termuxCopy
if ($tc.Text -match 'TERMUX_COPY_OK') {
  Pass 'Termux 10-autoroot.sh and adbkey(.pub) deployed'
} else {
  Write-Host ("[FAIL] Termux copy failed: " + $tc.Text)
  exit 1
}

Say '--- authorize Termux adb key in /data/misc/adb/adb_keys'
$adbKeyScript = @'
#!/system/bin/sh
PUB=/data/local/tmp/setup_termux/adbkey.pub
KEYS=/data/misc/adb/adb_keys
if [ ! -f "$KEYS" ]; then
  mkdir -p /data/misc/adb
  touch "$KEYS"
  chmod 640 "$KEYS"
  chown system:shell "$KEYS" 2>/dev/null
fi
LINE=$(cat "$PUB" | tr -d '\r\n')
if grep -qxF "$LINE" "$KEYS" 2>/dev/null; then
  echo ADBKEY_PRESENT
else
  printf '%s\n' "$LINE" >> "$KEYS"
  echo ADBKEY_ADDED
fi
'@
$p = Write-TempScript 'setup_adbkeys.sh' $adbKeyScript
Push-RemoteFile '/data/local/tmp' $p 'setup_adbkeys.sh'
Invoke-Sh 'chmod 755 /data/local/tmp/setup_adbkeys.sh' | Out-Null
$ak = Invoke-Su 'sh /data/local/tmp/setup_adbkeys.sh'
if ($ak.Text -match 'ADBKEY_PRESENT|ADBKEY_ADDED') { Pass ('adb_keys: ' + ($ak.Text -split "`n" | Select-Object -Last 1)) } else { Write-Host ("[FAIL] adb_keys update failed: " + $ak.Text); exit 1 }

Say '--- selftest Magisk module'
$stDir = '/data/local/tmp/setup_selftest'
Invoke-Sh ("rm -rf " + $stDir + "; mkdir -p " + $stDir) | Out-Null
$propLocal = Write-TempScript 'module.prop' $selftestProp
$postLocal = Write-TempScript 'post-fs-data.sh' $selftestPost
$servLocal = Write-TempScript 'service.sh' $selftestService
Push-RemoteFile $stDir $propLocal 'module.prop'
Push-RemoteFile $stDir $postLocal 'post-fs-data.sh'
Push-RemoteFile $stDir $servLocal 'service.sh'
$selftestScript = @'
#!/system/bin/sh
set -e
SRC=/data/local/tmp/setup_selftest
DST=/data/adb/modules/selftest
mkdir -p "$DST"
cp "$SRC/module.prop" "$DST/module.prop"
cp "$SRC/post-fs-data.sh" "$DST/post-fs-data.sh"
cp "$SRC/service.sh" "$DST/service.sh"
chmod 644 "$DST/module.prop"
chmod 755 "$DST/post-fs-data.sh" "$DST/service.sh"
echo SELFTEST_DEPLOYED
'@
$p = Write-TempScript 'setup_selftest.sh' $selftestScript
Push-RemoteFile '/data/local/tmp' $p 'setup_selftest.sh'
Invoke-Sh 'chmod 755 /data/local/tmp/setup_selftest.sh' | Out-Null
$sd = Invoke-Su 'sh /data/local/tmp/setup_selftest.sh'
if ($sd.Text -match 'SELFTEST_DEPLOYED') { Pass 'selftest module deployed' } else { Write-Host ("[FAIL] selftest module deploy failed: " + $sd.Text); exit 1 }

Say '--- persistent adb tcp port'
if ($adbPort -ne '5555') {
  $sp = Invoke-Sh 'setprop persist.adb.tcp.port 5555'
  $portNow = (Invoke-Sh 'getprop persist.adb.tcp.port').Text
  if ($portNow -eq '5555') { Pass 'persist.adb.tcp.port=5555' } else { Warn 'could not set persist.adb.tcp.port=5555; run: su -c setprop persist.adb.tcp.port 5555' }
} else { Pass 'persist.adb.tcp.port already 5555' }

Say '--- cleanup temporary files'
Invoke-Sh ("rm -rf " + $stage + " " + $stDir + " /data/local/tmp/setup_adbkeys.sh /data/local/tmp/setup_selftest.sh") | Out-Null
Pass 'temporary staging files removed'

Say ''
Say 'DEPLOY RESULT: OK. Next: reboot the headset, then run:'
Say '  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run-HeadlessRootTest.ps1 -Mode VerifyAuto'
exit 0