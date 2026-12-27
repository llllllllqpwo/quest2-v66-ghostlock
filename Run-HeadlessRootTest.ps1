<#
.SYNOPSIS
  Quest 2 v66 headless-root validation / Zygisk activation runner.

.DESCRIPTION
  This script never launches the kernel exploit and never reboots the device.
  It is meant to be run by the user AFTER a manual headset reboot:

    Mode AutoRootOnly  : wait for Termux:Boot -> gl_v66 -> rootd -> Magisk,
                         verify Magisk/su/module logs, collect evidence.
    Mode ActivateZygisk: (root already active) queue rootd command that runs
                         `runcon u:r:init:s0 setprop ctl.restart zygote`,
                         monitor device stability, and verify Zygisk load.
    Mode Full (default): AutoRootOnly, then ActivateZygisk if auto-root passed.
    Mode Query         : read-only snapshot only.

  All output is stored under gl_v66\logs\headless-<timestamp>\.
  No double quotes are used inside remote shell command strings because adb
  shell receives the command through Windows argv.

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run-HeadlessRootTest.ps1 -Mode Full

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run-HeadlessRootTest.ps1 -Mode Query
#>
param(
  [ValidateSet('Full','AutoRootOnly','ActivateZygisk','VerifyAuto','Query')]
  [string]$Mode = 'Full',
  [string]$Serial = 'YOUR_DEVICE_SERIAL',
  [string]$Adb = 'C:\platform-tools\adb.exe',
  [int]$OnlineTimeoutSec = 180,
  [int]$AutoRootTimeoutSec = 180,
  [int]$ReconnectTimeoutSec = 180,
  [int]$StabilitySeconds = 180,
  [string]$LogDir = ''
)

$ErrorActionPreference = 'Continue'
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not $LogDir) { $LogDir = Join-Path $PSScriptRoot 'logs' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$RunDir = Join-Path $LogDir ("headless-" + $stamp)
New-Item -ItemType Directory -Force -Path $RunDir | Out-Null
$script:LogFile = Join-Path $RunDir 'transcript.log'

function Log([string]$m) {
  $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss.fff'), $m
  Write-Host $line
  [System.IO.File]::AppendAllText($script:LogFile, $line + "`r`n", $script:Utf8NoBom)
}

function Save-Text([string]$name, [string]$text) {
  $p = Join-Path $RunDir $name
  [System.IO.File]::WriteAllText($p, [string]$text, $script:Utf8NoBom)
  return $p
}

function Adb-Shell([string]$cmd, [int]$timeoutSec = 30) {
  $o = Join-Path $RunDir ('_ao_' + [guid]::NewGuid().ToString('N') + '.txt')
  $e = Join-Path $RunDir ('_ae_' + [guid]::NewGuid().ToString('N') + '.txt')
  try {
    $p = Start-Process -FilePath $Adb -ArgumentList @('-s', $Serial, 'shell', $cmd) -PassThru -NoNewWindow -RedirectStandardOutput $o -RedirectStandardError $e
    $done = $false
    try { $done = $p.WaitForExit($timeoutSec * 1000) } catch {}
    if (-not $done) { try { $p.Kill() } catch {} }
    $out = ''
    if (Test-Path -LiteralPath $o) { $out += (Get-Content -LiteralPath $o -Raw -ErrorAction SilentlyContinue) }
    if (Test-Path -LiteralPath $e) {
      $err = Get-Content -LiteralPath $e -Raw -ErrorAction SilentlyContinue
      if ($err) { $out += $err }
    }
    if (-not $done) { $out += "`n[adb shell timeout after $timeoutSec s]" }
    return $out
  } finally {
    Remove-Item -LiteralPath $o, $e -Force -ErrorAction SilentlyContinue
  }
}

function Test-Online {
  try {
    $d = (& $Adb devices 2>$null | Out-String)
    return ($d -match ('(?m)^' + [regex]::Escape($Serial) + '\s+device\b'))
  } catch { return $false }
}

function Wait-Online([int]$timeoutSec = 60) {
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $lastLog = -100
  while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
    if (Test-Online) {
      $t = [int]$sw.Elapsed.TotalSeconds
      if ($t -ge 2) { Log ("[online] device online after " + $t + "s") }
      return $true
    }
    $t = [int]$sw.Elapsed.TotalSeconds
    if (($t - $lastLog) -ge 10) {
      Log ("[online] waiting for adb device ... " + $t + "s")
      $lastLog = $t
    }
    Start-Sleep -Milliseconds 1000
  }
  return $false
}

function Get-BootId {
  $o = Adb-Shell 'cat /proc/sys/kernel/random/boot_id 2>/dev/null' 10
  if ($o -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
    return $Matches[1].ToLower()
  }
  return ''
}

function Get-QuickStateText {
  $cmd = 'echo BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null); echo BOOTREASON=$(getprop ro.boot.bootreason); echo UPTIME=$(cat /proc/uptime 2>/dev/null); echo ENFORCE=$(cat /sys/fs/selinux/enforce 2>/dev/null); echo NATIVEBRIDGE=$(getprop ro.dalvik.vm.native.bridge); echo BOOTCOMPLETE=$(getprop sys.boot_completed); echo GL=$(pidof gl_v66); echo ROOTD_PIDFILE=$(cat /data/local/tmp/rootd.pid 2>/dev/null); echo MAGISKD=$(pidof magiskd); echo ZYGOTE=$(pidof zygote64); echo SYSTEM_SERVER=$(pidof system_server); echo ADBD=$(pidof adbd); echo TERMUX=$(pidof com.termux)'
  return (Adb-Shell $cmd 10)
}

function Save-QuickState([string]$tag) {
  $o = Get-QuickStateText
  Save-Text ("state-" + $tag + ".txt") $o | Out-Null
  Log ("[state:" + $tag + "] " + ($o.Trim() -replace "`r?`n", ' | '))
  return $o
}

function Get-ValueFromState([string]$text, [string]$key) {
  if ($text -match ('(?m)^' + [regex]::Escape($key) + '=(.*)$')) { return $Matches[1].Trim() }
  return ''
}

function Get-AutoRootEvidence([string]$tag) {
  $cmd = 'echo ==BOOT; cat /proc/sys/kernel/random/boot_id 2>/dev/null; echo ==BOOTREASON; getprop ro.boot.bootreason; echo ==STATE; echo ENFORCE=$(cat /sys/fs/selinux/enforce 2>/dev/null); echo NATIVEBRIDGE=$(getprop ro.dalvik.vm.native.bridge); echo GL=$(pidof gl_v66); echo MAGISKD=$(pidof magiskd); echo ZYGOTE=$(pidof zygote64); echo SYSTEM_SERVER=$(pidof system_server); echo ==ROOTFILES; ls -l /data/local/tmp/rootd.pid /data/local/tmp/post_root_boot.log /data/local/tmp/headless_status.txt /data/local/tmp/module_post_fs_data.log /data/local/tmp/module_service.log 2>&1; echo ==POSTBOOTLOG; cat /data/local/tmp/post_root_boot.log 2>&1; echo ==STATUS; cat /data/local/tmp/headless_status.txt 2>&1; echo ==MODPOST; cat /data/local/tmp/module_post_fs_data.log 2>&1; echo ==MODSVC; cat /data/local/tmp/module_service.log 2>&1; echo ==AUTOROOTLOG; run-as com.termux tail -80 files/home/autoroot.log 2>&1; echo ==MARKER; run-as com.termux cat files/home/.autoroot.boot_id 2>&1; echo ==PROC; ps -A 2>/dev/null | grep -E ''gl_v66|magiskd|adbd|zygote64|system_server|com.termux''; echo ==END'
  $o = Adb-Shell $cmd 25
  Save-Text ("autoroot-evidence-" + $tag + ".txt") $o | Out-Null
  Log ("[evidence:" + $tag + "] saved autoroot-evidence-" + $tag + ".txt (" + $o.Length + " chars)")
  return $o
}

function Collect-CrashEvidence {
  $cmd = 'echo ==BOOTREASON; getprop ro.boot.bootreason; echo ==PROPS; getprop | grep -i -E ''bootreason|panic|watchdog|power_on|reboot''; echo ==PSTORE; ls -l /sys/fs/pstore /data/pstore 2>&1; echo ==LASTKMSG; ls -l /proc/last_kmsg 2>&1; cat /proc/last_kmsg 2>&1 | tail -c 4000; echo ==CRASHLOG; logcat -d -b crash -t 200 2>&1 | tail -80; echo ==ALLLOG; logcat -d -b all -t 600 2>&1 | grep -i -E ''watchdog|kernel panic|Oops|BUG:|reboot|shutdown|fatal'' | tail -60; echo ==END'
  $o = Adb-Shell $cmd 60
  Save-Text 'crash-evidence.txt' $o | Out-Null
  Log ("[crash-evidence] saved (" + $o.Length + " chars)")
  return $o
}

function Wait-AutoRootReady([int]$timeoutSec) {
  $bootId = Get-BootId
  if (-not $bootId) { Log '[autoroot] cannot read boot_id'; return $false }
  Save-Text 'boot-id-at-wait.txt' $bootId | Out-Null
  Log ("[autoroot] waiting for auto-root on boot_id=" + $bootId + " (timeout " + $timeoutSec + "s)")
  $tpl = 'B=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null); RB=$(run-as com.termux grep -c ''new boot BOOTID_PLACEHOLDER'' files/home/autoroot.log 2>/dev/null); PG=$(grep -c POST_ROOT_DONE /data/local/tmp/post_root_boot.log 2>/dev/null); ST=$(test -s /data/local/tmp/headless_status.txt && echo 1 || echo 0); M=$(pidof magiskd); G=$(pidof gl_v66); echo B=$B RB=$RB PG=$PG ST=$ST M=$M G=$G'
  $cmd = $tpl.Replace('BOOTID_PLACEHOLDER', $bootId)
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $lastLog = -100
  while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
    if (-not (Test-Online)) {
      $t = [int]$sw.Elapsed.TotalSeconds
      if (($t - $lastLog) -ge 10) { Log ("[autoroot] +" + $t + "s device offline while waiting"); $lastLog = $t }
      Start-Sleep -Milliseconds 1000
      continue
    }
    $o = Adb-Shell $cmd 8
    $t = [int]$sw.Elapsed.TotalSeconds
    $ok = $false
    if ($o -match 'B=([0-9a-fA-F-]+)\s+RB=(\d*)\s+PG=(\d*)\s+ST=([01])\s+M=(\S*)\s+G=(\S*)') {
      $b = $Matches[1].ToLower(); $rb = [int]($Matches[2] + '0'); $pg = [int]($Matches[3] + '0'); $st = $Matches[4]; $m = $Matches[5]; $g = $Matches[6]
      if (($b -eq $bootId) -and ($rb -ge 1) -and ($pg -ge 1) -and ($st -eq '1') -and $m -and $g) { $ok = $true }
    }
    if ($ok) {
      Log ("[autoroot] READY after " + $t + "s: " + ($o.Trim() -replace "`r?`n", ' | '))
      return $true
    }
    if (($t - $lastLog) -ge 10) {
      Log ("[autoroot] +" + $t + "s not ready: " + ($o.Trim() -replace "`r?`n", ' | '))
      $lastLog = $t
    }
    Start-Sleep -Milliseconds 2000
  }
  Log ("[autoroot] TIMEOUT after " + $timeoutSec + "s")
  Get-AutoRootEvidence 'timeout' | Out-Null
  return $false
}

function Test-RootFunction([string]$tag) {
  $suShellCmd = 'su -c ''id; echo context=$(cat /proc/self/attr/current)'' 2>&1'
  $suShell = Adb-Shell $suShellCmd 15
  Save-Text ("su-shell-" + $tag + ".txt") $suShell | Out-Null
  $suTermuxCmd = 'run-as com.termux /system/bin/su -c ''id; echo context=$(cat /proc/self/attr/current)'' 2>&1'
  $suTermux = Adb-Shell $suTermuxCmd 15
  Save-Text ("su-termux-" + $tag + ".txt") $suTermux | Out-Null
  $okShell = ($suShell -match 'uid=0')
  $okTermux = ($suTermux -match 'uid=0')
  $script:LastSuShellOk = $okShell
  $script:LastSuTermuxOk = $okTermux
  Log ("[su:" + $tag + "] shell uid0=" + $okShell + " out=" + ($suShell.Trim() -replace "`r?`n", ' | '))
  Log ("[su:" + $tag + "] termux uid0=" + $okTermux + " out=" + ($suTermux.Trim() -replace "`r?`n", ' | '))
  return ($okShell -and $okTermux)
}

function Invoke-ActivateZygisk {
  Log '================ ACTIVATE ZYGISK (restart zygote service) ================'
  if (-not (Test-Online)) { Log '[zygisk] device offline, abort'; return $false }
  $bootBefore = Get-BootId
  $stateBefore = Save-QuickState 'zygisk-before'
  $zygoteBefore = Get-ValueFromState $stateBefore 'ZYGOTE'
  $ssBefore = Get-ValueFromState $stateBefore 'SYSTEM_SERVER'
  Log ("[zygisk] before: boot=" + $bootBefore + " zygote64=" + $zygoteBefore + " system_server=" + $ssBefore)

  $marker = (Adb-Shell 'run-as com.termux cat files/home/.autoroot.boot_id 2>/dev/null' 10).Trim()
  Log ("[zygisk] autoroot marker=" + $marker + " current_boot=" + $bootBefore)

  $magBefore = Adb-Shell 'su -c ''grep -i -e zygisk -e zygote /cache/magisk.log | tail -30'' 2>&1' 15
  Save-Text 'magisk-zygisk-before.txt' $magBefore | Out-Null
  $mapsBefore = Adb-Shell 'su -c ''p=$(pidof zygote64); echo zygote=$p; grep libzygisk /proc/$p/maps | head -5'' 2>&1' 15
  Save-Text 'zygote-maps-before.txt' $mapsBefore | Out-Null
  Log ("[zygisk] before zygote maps libzygisk lines: " + (($mapsBefore -split "`n" | Where-Object { $_ -match 'libzygisk' }).Count))

  $restartScript = @'
#!/system/bin/sh
echo "=== restart_zygote_only start $(date) boot=$(cat /proc/sys/kernel/random/boot_id) ==="
runcon u:r:init:s0 setprop ctl.restart zygote
echo "RESTART_ZYGOTE_RC=$?"
'@
  $restartScript = $restartScript -replace "`r`n", "`n"
  $restartLocal = Save-Text 'restart_zygote_only.sh' $restartScript
  $pushOut = (& $Adb -s $Serial push $restartLocal /data/local/tmp/restart_zygote_only.sh 2>&1 | Out-String)
  Log ('[zygisk] push restart_zygote_only.sh: ' + $pushOut.Trim())
  Adb-Shell 'chmod 755 /data/local/tmp/restart_zygote_only.sh' 10 | Out-Null

  $queueOut = Adb-Shell 'rm -f /data/local/tmp/rootout; printf ''sh /data/local/tmp/restart_zygote_only.sh\n'' > /data/local/tmp/rootcmd.sh' 10
  $restartAt = Get-Date
  Log ("[zygisk] queued zygote restart at " + $restartAt.ToString('HH:mm:ss.fff') + " " + ($queueOut.Trim() -replace "`r?`n", ' | '))

  $rcOut = ''
  $rcDeadline = (Get-Date).AddSeconds(10)
  while ((Get-Date) -lt $rcDeadline) {
    Start-Sleep -Milliseconds 500
    $rcOut = Adb-Shell 'cat /data/local/tmp/rootout 2>/dev/null' 5
    if ($rcOut -match 'RESTART_ZYGOTE_RC=') { break }
  }
  Save-Text 'restart-rootout.txt' $rcOut | Out-Null
  $rcOk = ($rcOut -match 'RESTART_ZYGOTE_RC=0')
  Log ("[zygisk] rootd restart output (rc0=" + $rcOk + "): " + ($rcOut.Trim() -replace "`r?`n", ' | '))

  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $deadline = (Get-Date).AddSeconds($StabilitySeconds)
  $offline = $false
  $offlineAt = $null
  $onlineAgainAt = $null
  $rebootDetected = $false
  $lastLog = -100
  $lastZygote = ''
  $lastSystem = ''

  while ((Get-Date) -lt $deadline) {
    if (-not (Test-Online)) {
      if (-not $offline) {
        $offline = $true
        $offlineAt = Get-Date
        Log ("[monitor] device OFFLINE at +" + [int]$sw.Elapsed.TotalSeconds + "s")
      }
      $reonline = $false
      $reDeadline = (Get-Date).AddSeconds($ReconnectTimeoutSec)
      while ((Get-Date) -lt $reDeadline) {
        if (Test-Online) { $reonline = $true; break }
        Start-Sleep -Milliseconds 1000
      }
      if ($reonline) {
        $onlineAgainAt = Get-Date
        Log ("[monitor] device ONLINE again at +" + [int]$sw.Elapsed.TotalSeconds + "s")
        Start-Sleep -Seconds 6
        $bootAfterOff = Get-BootId
        Log ("[monitor] boot_id after reconnect=" + $bootAfterOff + " (before=" + $bootBefore + ")")
        if ($bootAfterOff -and ($bootAfterOff -ne $bootBefore)) { $rebootDetected = $true }
      } else {
        Log ("[monitor] device STILL OFFLINE after " + $ReconnectTimeoutSec + "s")
      }
      break
    }

    $q = Adb-Shell 'echo B=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null); echo Z=$(pidof zygote64); echo S=$(pidof system_server); echo G=$(pidof gl_v66); echo M=$(pidof magiskd)' 6
    $t = [int]$sw.Elapsed.TotalSeconds
    $bNow = ''; $z = ''; $s = ''; $g = ''; $m = ''
    if ($q -match 'B=([0-9a-fA-F-]+)') { $bNow = $Matches[1].ToLower() }
    if ($q -match 'Z=(\d*)') { $z = $Matches[1] }
    if ($q -match 'S=(\d*)') { $s = $Matches[1] }
    if ($q -match 'G=(\d*)') { $g = $Matches[1] }
    if ($q -match 'M=(\d*)') { $m = $Matches[1] }
    if ($bNow -and ($bNow -ne $bootBefore)) {
      $rebootDetected = $true
      Log ("[monitor] boot_id CHANGED at +" + $t + "s: " + $bNow + " (before=" + $bootBefore + ")")
      break
    }
    if ($z -and ($z -ne $lastZygote)) {
      Log ("[monitor] +" + $t + "s zygote64=" + $z + " system_server=" + $s + " gl_v66=" + $g + " magiskd=" + $m)
      $lastZygote = $z
      $lastSystem = $s
    } elseif (($t - $lastLog) -ge 10) {
      Log ("[monitor] +" + $t + "s alive zygote64=" + $z + " system_server=" + $s + " gl_v66=" + $g + " magiskd=" + $m)
      $lastLog = $t
    }
    Start-Sleep -Milliseconds 2000
  }

  $stableSec = [int]$sw.Elapsed.TotalSeconds
  Log ("[monitor] monitor loop ended after " + $stableSec + "s offline=" + $offline + " rebootDetected=" + $rebootDetected)

  if ($offline -or $rebootDetected) {
    Log '[zygisk] instability/reboot detected; collecting crash evidence'
    Get-AutoRootEvidence 'after-reboot' | Out-Null
    Save-QuickState 'after-reboot' | Out-Null
    Collect-CrashEvidence | Out-Null
    $sum = @()
    $sum += 'result=FAIL'
    $sum += 'reason=offline_or_reboot_during_zygote_restart'
    $sum += 'before_boot_id=' + $bootBefore
    $sum += 'rebootDetected=' + $rebootDetected
    $sum += 'offline=' + $offline
    $sum += 'run_dir=' + $RunDir
    $sumText = $sum -join "`r`n"
    Save-Text 'summary.txt' $sumText | Out-Null
    Log ("================ SUMMARY ================`n" + $sumText)
    return $false
  }

  Log '[zygisk] stable window elapsed; collecting final verification evidence'
  $stateAfter = Save-QuickState 'zygisk-after'
  Get-AutoRootEvidence 'after-zygisk' | Out-Null

  $zAfter = (Adb-Shell 'pidof zygote64' 5).Trim()
  $ssAfter = (Adb-Shell 'pidof system_server' 5).Trim()
  $glAfter = (Adb-Shell 'pidof gl_v66' 5).Trim()
  $magiskdAfter = (Adb-Shell 'pidof magiskd' 5).Trim()
  $nativeBridge = Get-ValueFromState $stateAfter 'NATIVEBRIDGE'
  $suAfter = Test-RootFunction 'after-zygisk'

  $magAfter = Adb-Shell 'su -c ''grep -i -e zygisk -e zygote /cache/magisk.log | tail -40'' 2>&1' 15
  Save-Text 'magisk-zygisk-after.txt' $magAfter | Out-Null
  $mapsAfter = Adb-Shell 'su -c ''p=$(pidof zygote64); echo zygote=$p; grep libzygisk /proc/$p/maps | head -8'' 2>&1' 15
  Save-Text 'zygote-maps-after.txt' $mapsAfter | Out-Null
  $modLogs = Adb-Shell 'echo ==MODPOST; cat /data/local/tmp/module_post_fs_data.log 2>&1; echo ==MODSVC; cat /data/local/tmp/module_service.log 2>&1' 10
  Save-Text 'module-logs-after.txt' $modLogs | Out-Null

  $zygoteChanged = ($zAfter -ne '') -and ($zAfter -ne $zygoteBefore)
  $ssChanged = ($ssAfter -ne '') -and ($ssAfter -ne $ssBefore)
  $zygiskMapOk = ($mapsAfter -match 'libzygisk\.so')
  $zygiskLogOk = ($magAfter -match 'zygisk.*load success')
  $modOk = ($modLogs -match 'module_post_fs_data' -or $modLogs -match 'uid=0')

  $pass = (-not $offline) -and (-not $rebootDetected) -and $rcOk -and $zygoteChanged -and $ssChanged -and $zygiskMapOk -and $zygiskLogOk -and $suAfter -and ($glAfter -ne '') -and ($magiskdAfter -ne '')

  $sum = @()
  $sum += 'result=' + $(if ($pass) { 'PASS' } else { 'FAIL' })
  $sum += 'before_boot_id=' + $bootBefore
  $sum += 'boot_id_after=' + (Get-ValueFromState $stateAfter 'BOOT')
  $sum += 'reboot_detected=' + $rebootDetected
  $sum += 'offline_during_test=' + $offline
  $sum += 'restart_zygote_rc0=' + $rcOk
  $sum += 'zygote64_before=' + $zygoteBefore
  $sum += 'zygote64_after=' + $zAfter
  $sum += 'system_server_before=' + $ssBefore
  $sum += 'system_server_after=' + $ssAfter
  $sum += 'zygote_pid_changed=' + $zygoteChanged
  $sum += 'system_server_pid_changed=' + $ssChanged
  $sum += 'native_bridge=' + $nativeBridge
  $sum += 'zygisk_load_success_log=' + $zygiskLogOk
  $sum += 'zygote_maps_has_libzygisk=' + $zygiskMapOk
  $sum += 'su_shell_ok=' + $script:LastSuShellOk
  $sum += 'su_termux_ok=' + $script:LastSuTermuxOk
  $sum += 'gl_v66_alive=' + ($glAfter -ne '')
  $sum += 'magiskd_alive=' + ($magiskdAfter -ne '')
  $sum += 'stable_seconds=' + $stableSec
  $sum += 'run_dir=' + $RunDir
  $sumText = $sum -join "`r`n"
  Save-Text 'summary.txt' $sumText | Out-Null
  Log ("================ SUMMARY ================`n" + $sumText)
  return $pass
}

function Invoke-VerifyAuto {
  Log '================ VERIFY FULL AUTO (no manual zygote restart) ================'
  if (-not (Wait-Online 30)) { Log '[verify] device offline'; return $false }
  Save-QuickState 'verify-pre' | Out-Null
  if (-not (Wait-AutoRootReady $AutoRootTimeoutSec)) { Log '[verify] auto-root not ready'; return $false }
  Get-AutoRootEvidence 'verify-ready' | Out-Null

  $statusText = Adb-Shell 'cat /data/local/tmp/headless_status.txt 2>/dev/null' 10
  Save-Text 'headless-status-verify.txt' $statusText | Out-Null
  $autoResult = Get-ValueFromState $statusText 'zygote_auto'
  $bootBefore = Get-ValueFromState $statusText 'boot_id'
  if (-not $bootBefore) { $bootBefore = Get-BootId }
  $z = Get-ValueFromState $statusText 'zygote'
  $ss = Get-ValueFromState $statusText 'system_server'
  $gl = Get-ValueFromState $statusText 'gl_v66'
  $md = Get-ValueFromState $statusText 'magiskd'
  $nb = Get-ValueFromState $statusText 'nativebridge'
  Log ("[verify] status: zygote_auto=" + $autoResult + " boot_id=" + $bootBefore + " zygote=" + $z + " system_server=" + $ss + " gl_v66=" + $gl + " magiskd=" + $md + " nativebridge=" + $nb)

  $zygoteAutoLog = Adb-Shell 'cat /data/local/tmp/zygote_auto.log 2>&1 | tail -30' 10
  Save-Text 'zygote-auto-log.txt' $zygoteAutoLog | Out-Null
  Log ("[verify] zygote_auto.log tail: " + ($zygoteAutoLog.Trim() -replace "`r?`n", ' | '))

  $rootOk = Test-RootFunction 'auto-verify'
  $mapsAfter = Adb-Shell 'su -c ''p=$(pidof zygote64); echo zygote=$p; grep libzygisk /proc/$p/maps | head -8'' 2>&1' 15
  Save-Text 'zygote-maps-verify.txt' $mapsAfter | Out-Null
  $mapsOk = ($mapsAfter -match 'libzygisk\.so')
  $magAfter = Adb-Shell 'su -c ''grep -i -e zygisk /cache/magisk.log | tail -30'' 2>&1' 15
  Save-Text 'magisk-zygisk-verify.txt' $magAfter | Out-Null
  $zygiskLogOk = ($magAfter -match 'zygisk.*load success')
  $modLogs = Adb-Shell 'echo ==MODPOST; cat /data/local/tmp/module_post_fs_data.log 2>&1; echo ==MODSVC; cat /data/local/tmp/module_service.log 2>&1' 10
  Save-Text 'module-logs-verify.txt' $modLogs | Out-Null

  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $deadline = (Get-Date).AddSeconds($StabilitySeconds)
  $offline = $false
  $rebootDetected = $false
  $lastLog = -100
  while ((Get-Date) -lt $deadline) {
    if (-not (Test-Online)) {
      $offline = $true
      Log ("[verify-monitor] device OFFLINE at +" + [int]$sw.Elapsed.TotalSeconds + "s")
      $reDeadline = (Get-Date).AddSeconds($ReconnectTimeoutSec)
      $reonline = $false
      while ((Get-Date) -lt $reDeadline) {
        if (Test-Online) { $reonline = $true; break }
        Start-Sleep -Milliseconds 1000
      }
      if ($reonline) {
        Start-Sleep -Seconds 6
        $b2 = Get-BootId
        Log ("[verify-monitor] online again, boot_id=" + $b2 + " (before=" + $bootBefore + ")")
        if ($b2 -and ($b2 -ne $bootBefore)) { $rebootDetected = $true }
      } else {
        Log '[verify-monitor] still offline'
      }
      break
    }
    $q = Adb-Shell 'echo B=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null); echo Z=$(pidof zygote64); echo S=$(pidof system_server); echo G=$(pidof gl_v66); echo M=$(pidof magiskd)' 6
    $t = [int]$sw.Elapsed.TotalSeconds
    $bNow = ''; $zNow = ''; $sNow = ''; $gNow = ''; $mNow = ''
    if ($q -match 'B=([0-9a-fA-F-]+)') { $bNow = $Matches[1].ToLower() }
    if ($q -match 'Z=(\d*)') { $zNow = $Matches[1] }
    if ($q -match 'S=(\d*)') { $sNow = $Matches[1] }
    if ($q -match 'G=(\d*)') { $gNow = $Matches[1] }
    if ($q -match 'M=(\d*)') { $mNow = $Matches[1] }
    if ($bNow -and ($bNow -ne $bootBefore)) {
      $rebootDetected = $true
      Log ("[verify-monitor] boot_id CHANGED at +" + $t + "s: " + $bNow)
      break
    }
    if (($t - $lastLog) -ge 10) {
      Log ("[verify-monitor] +" + $t + "s alive zygote64=" + $zNow + " system_server=" + $sNow + " gl_v66=" + $gNow + " magiskd=" + $mNow)
      $lastLog = $t
    }
    Start-Sleep -Milliseconds 2000
  }

  $stableSec = [int]$sw.Elapsed.TotalSeconds
  $glAlive = $false; $magiskAlive = $false; $ssAlive = $false; $zAlive = $false
  if (Test-Online) {
    $glAlive = ((Adb-Shell 'pidof gl_v66' 5).Trim() -ne '')
    $magiskAlive = ((Adb-Shell 'pidof magiskd' 5).Trim() -ne '')
    $ssAlive = ((Adb-Shell 'pidof system_server' 5).Trim() -ne '')
    $zAlive = ((Adb-Shell 'pidof zygote64' 5).Trim() -ne '')
    Get-AutoRootEvidence 'verify-after' | Out-Null
  } else {
    Collect-CrashEvidence | Out-Null
  }

  $pass = (-not $offline) -and (-not $rebootDetected) -and ($autoResult -eq 'restarted') -and $rootOk -and $mapsOk -and $zygiskLogOk -and $glAlive -and $magiskAlive -and $ssAlive -and $zAlive
  $sum = @()
  $sum += 'result=' + $(if ($pass) { 'PASS' } else { 'FAIL' })
  $sum += 'mode=VerifyFullAuto'
  $sum += 'boot_before=' + $bootBefore
  $sum += 'boot_id_now=' + (Get-BootId)
  $sum += 'zygote_auto_result=' + $autoResult
  $sum += 'zygote_auto_restarted=' + ($autoResult -eq 'restarted')
  $sum += 'reboot_detected=' + $rebootDetected
  $sum += 'offline_during_test=' + $offline
  $sum += 'su_shell_ok=' + $script:LastSuShellOk
  $sum += 'su_termux_ok=' + $script:LastSuTermuxOk
  $sum += 'native_bridge=' + $nb
  $sum += 'zygote_maps_has_libzygisk=' + $mapsOk
  $sum += 'zygisk_load_success_log=' + $zygiskLogOk
  $sum += 'gl_v66_alive=' + $glAlive
  $sum += 'magiskd_alive=' + $magiskAlive
  $sum += 'zygote64_alive=' + $zAlive
  $sum += 'system_server_alive=' + $ssAlive
  $sum += 'stable_seconds=' + $stableSec
  $sum += 'run_dir=' + $RunDir
  $sumText = $sum -join "`r`n"
  Save-Text 'summary.txt' $sumText | Out-Null
  Log ("================ SUMMARY ================`n" + $sumText)
  return $pass
}

Log ("session start mode=$Mode serial=$Serial adb=$Adb run_dir=$RunDir")
if (-not (Test-Path -LiteralPath $Adb)) { Log ("[!] adb not found: " + $Adb); exit 2 }

if ($Mode -eq 'VerifyAuto') {
  if (-not (Wait-Online $OnlineTimeoutSec)) { Log '[!] device not online; abort'; exit 3 }
  $pass = Invoke-VerifyAuto
  if ($pass) {
    Log '================ FULL AUTO ROOT + MAGISK + ZYGISK PASS ================'
    Log ('done. transcript: ' + $script:LogFile)
    exit 0
  } else {
    Log '================ FULL AUTO ROOT + MAGISK + ZYGISK FAIL ================'
    Log ('done. transcript: ' + $script:LogFile)
    exit 6
  }
}

if ($Mode -eq 'Query') {
  Log '---- QUERY: read-only snapshot ----'
  if (Wait-Online 10) {
    Save-QuickState 'query' | Out-Null
    Get-AutoRootEvidence 'query' | Out-Null
  } else {
    Log '[!] device not online'
  }
  Log ('done. transcript: ' + $script:LogFile)
  exit 0
}

if ($Mode -in @('Full','AutoRootOnly')) {
  if (-not (Wait-Online $OnlineTimeoutSec)) { Log '[!] device not online; abort'; exit 3 }
  Save-QuickState 'pre' | Out-Null
  if (-not (Wait-AutoRootReady $AutoRootTimeoutSec)) {
    Log '[!] auto-root did not become ready; aborting'
    Log ('done. transcript: ' + $script:LogFile)
    exit 4
  }
  Get-AutoRootEvidence 'ready' | Out-Null
  $rootOk = Test-RootFunction 'autoroot'
  if (-not $rootOk) {
    Log '[!] auto-root became ready but su verification failed; aborting'
    Log ('done. transcript: ' + $script:LogFile)
    exit 5
  }
  if ($Mode -eq 'AutoRootOnly') {
    Log '================ AUTO_ROOT_ONLY PASS ================'
    Log ('done. transcript: ' + $script:LogFile)
    exit 0
  }
}

if ($Mode -in @('Full','ActivateZygisk')) {
  if ($Mode -eq 'ActivateZygisk') {
    if (-not (Wait-Online 30)) { Log '[!] device not online; abort'; exit 3 }
    $rootOk = Test-RootFunction 'preactivate'
    if (-not $rootOk) { Log '[!] root/su not active; abort activation'; exit 5 }
  }
  $pass = Invoke-ActivateZygisk
  if ($pass) {
    Log '================ HEADLESS ROOT + ZYGISK PASS ================'
    Log ('done. transcript: ' + $script:LogFile)
    exit 0
  } else {
    Log '================ HEADLESS ROOT + ZYGISK FAIL ================'
    Log ('done. transcript: ' + $script:LogFile)
    exit 6
  }
}

Log ('done. transcript: ' + $script:LogFile)
exit 0