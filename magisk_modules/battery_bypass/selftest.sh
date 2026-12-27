#!/system/bin/sh
WORKER=/data/adb/modules/battery_bypass/worker.sh
CAP=/data/local/tmp/bp_test_cap
LOG=/data/local/tmp/bp_test.log
PIDFILE=/data/local/tmp/bp_test.pid
rm -f "$LOG" "$LOG.1" "$PIDFILE"
echo 82 > "$CAP"
BATTERY_BYPASS_CAP_FILE="$CAP" BATTERY_BYPASS_LOG="$LOG" BATTERY_BYPASS_POLL=1 nohup sh "$WORKER" >/dev/null 2>&1 &
pid=$!
echo "$pid" > "$PIDFILE"
show() {
  fcc=$(cat /sys/class/power_supply/main/force_main_fcc)
  b=$(cat /sys/class/power_supply/battery/current_now)
  u=$(cat /sys/class/power_supply/usb/input_current_now)
  echo "cap=$1 fcc=$fcc b_i=$b usb_i=$u"
}
step() {
  echo "$1" > "$CAP"
  sleep 2
  show "$1"
}
sleep 2
show 82
step 69
step 51
step 50
step 60
step 69
step 70
kill "$pid" 2>/dev/null
sleep 1
echo "fcc_after_kill=$(cat /sys/class/power_supply/main/force_main_fcc)"
rm -f "$CAP" "$PIDFILE"
echo === log
cat "$LOG"