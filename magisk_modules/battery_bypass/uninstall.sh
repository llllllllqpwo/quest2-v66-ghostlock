#!/system/bin/sh
# Restore normal charging when the module is removed.
FCC_FILE=/sys/class/power_supply/main/force_main_fcc
PIDFILE=/data/local/tmp/battery_bypass.pid

if [ -f "$PIDFILE" ]; then
  pid=$(cat "$PIDFILE" 2>/dev/null | tr -d '\r\n ')
  case "$pid" in
    ''|*[!0-9]*) ;;
    *)
      kill "$pid" 2>/dev/null
      sleep 1
      kill -9 "$pid" 2>/dev/null
      ;;
  esac
  rm -f "$PIDFILE"
fi

for p in $(pgrep -f 'battery_bypass/worker\.sh' 2>/dev/null); do
  if [ "$p" != "$$" ]; then
    kill -9 "$p" 2>/dev/null
  fi
done

echo 1800000 > "$FCC_FILE" 2>/dev/null
rm -f /data/local/tmp/battery_bypass.log /data/local/tmp/battery_bypass.log.1
exit 0