#!/system/bin/sh
echo "=== run_magisk_now start $(date) ==="
runcon u:r:shell:s0 env MAGISK_APK=/data/local/tmp/magisk.apk MAGISK_RESTART_ZYGOTE=0 MAGISK_RESULT=/data/local/tmp/magisk_result sh /data/local/tmp/magisk_boot.sh
rc=$?
echo "MAGISK_SCRIPT_RC=$rc"
echo "--- magisk_result"
cat /data/local/tmp/magisk_result 2>&1
echo "--- proces"
ps -A | grep -E "magisk|zygote|gl_v66|adbd" | head -20
echo MAGISK_NOW_DONE