#!/data/data/com.termux/files/usr/bin/sh
# Termux:Boot autoroot v3 (per-boot lock, duplicate guard, non-blocking launch)
HOME=/data/data/com.termux/files/home
PREFIX=/data/data/com.termux/files/usr
export HOME PREFIX
export TMPDIR="$PREFIX/tmp"
export PATH="$PREFIX/bin:/system/bin:$PATH"
mkdir -p "$TMPDIR"
ADB="$PREFIX/bin/adb"
ADB_URL="127.0.0.1:5555"
LOG="$HOME/autoroot.log"
log(){ echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$LOG"; }
log "=== autoroot start uid=$(id -u) ==="
BOOT_LOCAL=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '\r\n')
if [ -z "$BOOT_LOCAL" ]; then BOOT_LOCAL=unknown; fi
MARK="$HOME/.autoroot.boot_id"
if [ -f "$MARK" ] && [ "$(tr -d '\r\n' < "$MARK" 2>/dev/null)" = "$BOOT_LOCAL" ]; then
  log "boot $BOOT_LOCAL already handled; exit"
  exit 0
fi
LOCK="$HOME/.autoroot.lock.$BOOT_LOCAL"
if ! mkdir "$LOCK" 2>/dev/null; then log "another autoroot running for boot $BOOT_LOCAL; exit"; exit 0; fi
trap 'rmdir "$LOCK" 2>/dev/null' 0
i=0
while [ "$(getprop sys.boot_completed 2>/dev/null | tr -d '\r')" != "1" ] && [ $i -lt 60 ]; do sleep 2; i=$((i+1)); done
log "boot_completed=$(getprop sys.boot_completed 2>/dev/null | tr -d '\r') waited=$((i*2))s; settling 25s"
sleep 25
conn=0
for i in 1 2 3 4 5 6 7 8 9 10; do
  out=$("$ADB" connect "$ADB_URL" 2>&1)
  if "$ADB" -s "$ADB_URL" get-state 2>/dev/null | grep -q '^device$'; then conn=1; break; fi
  sleep 2
done
if [ "$conn" != 1 ]; then log "local adb connect failed: $out"; exit 1; fi
log "local adb connected"
BOOT_ID=$("$ADB" -s "$ADB_URL" shell 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r\n')
if [ "$BOOT_ID" != "$BOOT_LOCAL" ]; then log "boot_id mismatch local=$BOOT_LOCAL remote=$BOOT_ID; exit"; exit 1; fi
if [ -f "$MARK" ] && [ "$(tr -d '\r\n' < "$MARK" 2>/dev/null)" = "$BOOT_ID" ]; then log "boot $BOOT_ID already handled; exit"; exit 0; fi
echo "$BOOT_ID" > "$MARK"
log "new boot $BOOT_ID; launching gl_v66 via local adb shell"
"$ADB" -s "$ADB_URL" shell 'id; cd /data/local/tmp; rm -f gl_v66.log rootout rootd.pid rootcmd.sh; GL_HOLD=20 setsid ./gl_v66 root >/dev/null 2>&1 </dev/null & echo LAUNCHED:$!' >> "$LOG" 2>&1
log "launch command returned rc=$?"
ok=0; i=0
while [ $i -lt 60 ]; do
  if "$ADB" -s "$ADB_URL" shell 'test -s /data/local/tmp/rootd.pid' >/dev/null 2>&1; then ok=1; break; fi
  sleep 2; i=$((i+1))
done
if [ "$ok" != 1 ]; then log "rootd not up after $((i*2))s"; exit 1; fi
log "rootd up after $((i*2))s; queueing post_root_boot.sh"
"$ADB" -s "$ADB_URL" shell 'rm -f /data/local/tmp/post_root_boot.log /data/local/tmp/headless_status.txt; printf "sh /data/local/tmp/post_root_boot.sh\n" > /data/local/tmp/rootcmd.sh'
done3=0; i=0
while [ $i -lt 60 ]; do
  if "$ADB" -s "$ADB_URL" shell 'grep -q POST_ROOT_DONE /data/local/tmp/post_root_boot.log 2>/dev/null' 2>/dev/null; then done3=1; break; fi
  sleep 2; i=$((i+1))
done
log "post_root_boot done=$done3 waited=$((i*2))s"