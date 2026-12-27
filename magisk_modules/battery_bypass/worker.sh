#!/system/bin/sh
# Quest 2 v66 battery bypass controller.
#
# capability: force_main_fcc is quantized by the charger hardware.
#   50000 is the lowest nonzero step (50 mA): USB keeps powering the system
#   while battery charge current stays near 0 (no net charging).
#   10000 and below round to 0 and cut USB input current.
#
# Policy (hysteresis):
#   cap >= HIGH (70):  force_main_fcc = 50000  (USB power, battery not charging)
#   cap <= LOW  (50):  force_main_fcc = 1800000 (normal charge, charge back to 70)
#   LOW < cap < HIGH:  keep current mode

CAP_FILE=${BATTERY_BYPASS_CAP_FILE:-/sys/class/power_supply/battery/capacity}
FCC_FILE=${BATTERY_BYPASS_FCC_FILE:-/sys/class/power_supply/main/force_main_fcc}
FCC_CHARGE=${BATTERY_BYPASS_FCC_CHARGE:-1800000}
FCC_BYPASS=${BATTERY_BYPASS_FCC_BYPASS:-50000}
HIGH=${BATTERY_BYPASS_HIGH:-70}
LOW=${BATTERY_BYPASS_LOW:-50}
POLL=${BATTERY_BYPASS_POLL:-5}
LOG=${BATTERY_BYPASS_LOG:-/data/local/tmp/battery_bypass.log}

log() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"
}

read_cap() {
  c=$(cat "$CAP_FILE" 2>/dev/null | tr -d '\r\n ')
  case "$c" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$c" -ge 0 ] && [ "$c" -le 100 ] || return 1
  CAP=$c
  return 0
}

apply_fcc() {
  target=$1
  reason=$2
  cur=$(cat "$FCC_FILE" 2>/dev/null | tr -d '\r\n ')
  if [ "$cur" = "$target" ]; then
    return 0
  fi
  echo "$target" > "$FCC_FILE" 2>/dev/null
  rc=$?
  after=$(cat "$FCC_FILE" 2>/dev/null | tr -d '\r\n ')
  log "mode=$MODE cap=${CAP:-?} fcc=$cur->$after target=$target rc=$rc ($reason)"
  if [ "$after" != "$target" ]; then
    log "WARN write did not stick: target=$target readback=$after"
  fi
}

cleanup() {
  cur=$(cat "$FCC_FILE" 2>/dev/null | tr -d '\r\n ')
  if [ "$cur" != "$FCC_CHARGE" ]; then
    echo "$FCC_CHARGE" > "$FCC_FILE" 2>/dev/null
  fi
  log "stopped pid=$$ mode=$MODE cap=${CAP:-?} restored_fcc=$FCC_CHARGE"
  exit 0
}
trap cleanup TERM INT

MODE=""
wait_logged=0
while ! read_cap; do
  if [ "$wait_logged" = 0 ]; then
    log "waiting for valid battery capacity from $CAP_FILE"
    wait_logged=1
  fi
  sleep 2
done

if [ "$CAP" -ge "$HIGH" ]; then
  MODE=bypass
  apply_fcc "$FCC_BYPASS" "startup cap=$CAP >= $HIGH"
else
  MODE=charge
  apply_fcc "$FCC_CHARGE" "startup cap=$CAP < $HIGH"
fi
LAST_CAP=$CAP
log "started pid=$$ mode=$MODE cap=$CAP high=$HIGH low=$LOW charge_fcc=$FCC_CHARGE bypass_fcc=$FCC_BYPASS poll=${POLL}s"

while true; do
  if read_cap; then
    if [ "$MODE" = "charge" ] && [ "$CAP" -ge "$HIGH" ]; then
      MODE=bypass
      apply_fcc "$FCC_BYPASS" "cap=$CAP >= $HIGH"
    elif [ "$MODE" = "bypass" ] && [ "$CAP" -le "$LOW" ]; then
      MODE=charge
      apply_fcc "$FCC_CHARGE" "cap=$CAP <= $LOW"
    else
      if [ "$MODE" = "bypass" ]; then
        target=$FCC_BYPASS
      else
        target=$FCC_CHARGE
      fi
      cur=$(cat "$FCC_FILE" 2>/dev/null | tr -d '\r\n ')
      if [ "$cur" != "$target" ]; then
        apply_fcc "$target" "self-heal cap=$CAP"
      fi
    fi
    if [ "$CAP" != "$LAST_CAP" ]; then
      log "cap=$LAST_CAP->$CAP mode=$MODE"
      LAST_CAP=$CAP
    fi
  fi
  sleep "$POLL"
done