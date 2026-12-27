#!/system/bin/sh
# Magisk late_start service script: launch the battery bypass worker.
MODDIR=/data/adb/modules/battery_bypass
LOG=/data/local/tmp/battery_bypass.log
PIDFILE=/data/local/tmp/battery_bypass.pid
WORKER="$MODDIR/worker.sh"
FCC_FILE=/sys/class/power_supply/main/force_main_fcc
CHARGE_FCC=1800000

# Rotate log if it grows past 128 KiB.
if [ -f "$LOG" ]; then
  size=$(wc -c < "$LOG" 2>/dev/null | tr -d ' ')
  case "$size" in ''|*[!0-9]*) size=0 ;; esac
  if [ "$size" -gt 131072 ]; then
    mv -f "$LOG" "$LOG.1" 2>/dev/null
  fi
fi

# Stop previous worker from pidfile.
if [ -f "$PIDFILE" ]; then
  old=$(cat "$PIDFILE" 2>/dev/null | tr -d '\r\n ')
  case "$old" in
    ''|*[!0-9]*) ;;
    *)
      if kill -0 "$old" 2>/dev/null; then
        kill "$old" 2>/dev/null
        sleep 1
        kill -9 "$old" 2>/dev/null
      fi
      ;;
  esac
  rm -f "$PIDFILE"
fi

# Also stop any stray worker instance.
for p in $(pgrep -f 'battery_bypass/worker\.sh' 2>/dev/null); do
  if [ "$p" != "$$" ]; then
    kill -9 "$p" 2>/dev/null
  fi
done

# Fail-safe: restore normal charging before the new worker applies its policy.
# If the worker fails to start, the device still charges normally.
echo "$CHARGE_FCC" > "$FCC_FILE" 2>/dev/null

if [ ! -f "$WORKER" ]; then
  echo "$(date '+%Y-%m-%d %H:%M:%S') ERROR worker missing: $WORKER" >> "$LOG"
  exit 1
fi

nohup sh "$WORKER" >> "$LOG" 2>&1 < /dev/null &
pid=$!
echo "$pid" > "$PIDFILE"
sleep 1
if ! kill -0 "$pid" 2>/dev/null; then
  actual=$(pgrep -f 'battery_bypass/worker\.sh' 2>/dev/null | head -1)
  if [ -n "$actual" ]; then
    pid=$actual
    echo "$pid" > "$PIDFILE"
  fi
fi
if kill -0 "$pid" 2>/dev/null; then
  echo "$(date '+%Y-%m-%d %H:%M:%S') service started worker pid=$pid" >> "$LOG"
else
  echo "$(date '+%Y-%m-%d %H:%M:%S') ERROR worker exited immediately; restored fcc=$CHARGE_FCC" >> "$LOG"
  echo "$CHARGE_FCC" > "$FCC_FILE" 2>/dev/null
fi
exit 0