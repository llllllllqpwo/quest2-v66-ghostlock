#!/system/bin/sh
LOG=/data/local/tmp/post_root_boot.log
exec >"$LOG" 2>&1
echo "=== post_root_boot start $(date) uid=$(id -u) ==="
runcon u:r:shell:s0 env MAGISK_APK=/data/local/tmp/magisk.apk MAGISK_RESTART_ZYGOTE=0 MAGISK_RESULT=/data/local/tmp/magisk_result sh /data/local/tmp/magisk_boot.sh
rc=$?
echo "magisk_boot rc=$rc"
runcon u:r:shell:s0 sh -c '
 /debug_ramdisk/magisk64 --sqlite "INSERT OR REPLACE INTO settings (key,value) VALUES(\"zygisk\",1)" 2>&1
 /debug_ramdisk/magisk64 --sqlite "INSERT OR REPLACE INTO policies (uid, policy, until, logging, notification) VALUES (10128,2,0,1,1);" 2>&1
 /debug_ramdisk/magisk64 --sqlite "INSERT OR REPLACE INTO policies (uid, policy, until, logging, notification) VALUES (2000,2,0,1,1);" 2>&1
' 2>&1
sleep 4
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id | tr -d '\r\n')
BOOT_REASON=$(getprop ro.boot.bootreason)
DB=$(runcon u:r:shell:s0 /debug_ramdisk/magisk64 --sqlite "SELECT key || '=' || value FROM settings" 2>&1 | tr '\n' ' ')
POL=$(runcon u:r:shell:s0 /debug_ramdisk/magisk64 --sqlite "SELECT uid || ':' || policy FROM policies" 2>&1 | tr '\n' ' ')
{
 echo "time=$(date)"
 echo "uid=$(id -u)"
 echo "boot_id=$BOOT_ID"
 echo "bootreason=$BOOT_REASON"
 echo "enforce=$(getenforce)"
 echo "magiskd=$(pgrep -x magiskd)"
 echo "magisk_ver=$(/debug_ramdisk/magisk64 -v 2>&1)"
 echo "db=$DB"
 echo "policies=$POL"
 echo "zygote=$(pidof zygote64)"
 echo "system_server=$(pidof system_server)"
 echo "gl_v66=$(pidof gl_v66)"
 echo "adbd=$(pidof adbd)"
 echo "nativebridge=$(getprop ro.dalvik.vm.native.bridge)"
 echo "modules=$(ls -1 /data/adb/modules 2>/dev/null | tr '\n' ',')"
 echo "zygote_auto=pre"
} > /data/local/tmp/headless_status.txt 2>&1

# Guarded automatic Zygisk activation.
# NOTE: reboot while gl_v66 is alive intentionally panics during shutdown
# (exploit threads exit_pi_state_list path), so ro.boot.bootreason is NOT a
# reliable crash indicator. Use a pending/last_boot state machine instead:
# - write pending before zygote restart, clear it only after new zygote maps
#   libzygisk; if next boot still sees an old pending boot_id, create a
#   blocked latch and skip automatic restart so a bad restart cannot bootloop.
ZLOG=/data/local/tmp/zygote_auto.log
ZLAST=/data/local/tmp/zygote_auto.last_boot
ZPEND=/data/local/tmp/zygote_auto.pending
ZBLOCK=/data/local/tmp/zygote_auto.blocked
echo "[zygote_auto] === start $(date) boot=$BOOT_ID reason=$BOOT_REASON ===" >> "$ZLOG"
OLD_Z=$(pidof zygote64)
LAST_BOOT=$(cat "$ZLAST" 2>/dev/null | tr -d '\r\n')
PENDING_BOOT=$(cat "$ZPEND" 2>/dev/null | tr -d '\r\n')
NB=$(getprop ro.dalvik.vm.native.bridge)
HASLIB=0
if [ -f /system/lib64/libzygisk.so ]; then HASLIB=1; fi
AUTO_RESULT=skipped
if [ -f "$ZBLOCK" ]; then
  AUTO_RESULT=skip_blocked
  echo "[zygote_auto] skip: blocked latch exists ($(cat "$ZBLOCK" 2>/dev/null | tr '\n' ' ')); remove $ZBLOCK to retry" >> "$ZLOG"
elif [ -n "$PENDING_BOOT" ] && [ "$PENDING_BOOT" != "$BOOT_ID" ]; then
  AUTO_RESULT=skip_unconfirmed_prev_boot
  echo "[zygote_auto] BLOCKED: previous boot $PENDING_BOOT left unconfirmed zygote restart; creating $ZBLOCK and skipping" >> "$ZLOG"
  echo "prev_boot=$PENDING_BOOT current_boot=$BOOT_ID reason=$BOOT_REASON" > "$ZBLOCK"
  rm -f "$ZPEND"
elif [ "$LAST_BOOT" = "$BOOT_ID" ]; then
  AUTO_RESULT=skip_already_boot
  echo "[zygote_auto] skip: boot already handled" >> "$ZLOG"
elif [ "$NB" != "libzygisk.so" ] || [ "$HASLIB" != "1" ]; then
  AUTO_RESULT=skip_not_ready
  echo "[zygote_auto] skip: nativebridge=$NB libzygisk=$HASLIB" >> "$ZLOG"
else
  echo "$BOOT_ID" > "$ZLAST"
  echo "$BOOT_ID" > "$ZPEND"
  echo "[zygote_auto] restarting zygote service (old zygote64=$OLD_Z)" >> "$ZLOG"
  runcon u:r:init:s0 setprop ctl.restart zygote 2>&1
  RC=$?
  echo "[zygote_auto] ctl.restart rc=$RC" >> "$ZLOG"
  i=0
  NEW_Z=""
  MAPOK=0
  while [ $i -lt 30 ]; do
    sleep 1
    i=$((i+1))
    NEW_Z=$(pidof zygote64)
    if [ -n "$NEW_Z" ] && [ "$NEW_Z" != "$OLD_Z" ]; then
      if runcon u:r:shell:s0 sh -c "grep -q libzygisk /proc/$NEW_Z/maps" 2>/dev/null; then
        MAPOK=1
        break
      fi
    fi
  done
  if [ "$MAPOK" = "1" ]; then
    AUTO_RESULT=restarted
    rm -f "$ZPEND" "$ZBLOCK"
    echo "ok boot=$BOOT_ID old_zygote=$OLD_Z new_zygote=$NEW_Z time=$(date)" > /data/local/tmp/zygote_auto.state
    echo "[zygote_auto] success new zygote64=$NEW_Z maps_has_libzygisk=1 waited=${i}s" >> "$ZLOG"
  else
    AUTO_RESULT=restart_unverified
    echo "unverified boot=$BOOT_ID new_zygote=$NEW_Z time=$(date)" > /data/local/tmp/zygote_auto.state
    echo "[zygote_auto] unverified new zygote64=$NEW_Z waited=${i}s (pending kept)" >> "$ZLOG"
  fi
fi

{
 echo "time=$(date)"
 echo "uid=$(id -u)"
 echo "boot_id=$BOOT_ID"
 echo "bootreason=$BOOT_REASON"
 echo "enforce=$(getenforce)"
 echo "magiskd=$(pgrep -x magiskd)"
 echo "magisk_ver=$(/debug_ramdisk/magisk64 -v 2>&1)"
 echo "db=$DB"
 echo "policies=$POL"
 echo "zygote=$(pidof zygote64)"
 echo "system_server=$(pidof system_server)"
 echo "gl_v66=$(pidof gl_v66)"
 echo "adbd=$(pidof adbd)"
 echo "nativebridge=$(getprop ro.dalvik.vm.native.bridge)"
 echo "modules=$(ls -1 /data/adb/modules 2>/dev/null | tr '\n' ',')"
 echo "zygote_auto=$AUTO_RESULT"
} > /data/local/tmp/headless_status.txt 2>&1
cat /data/local/tmp/headless_status.txt
echo POST_ROOT_DONE