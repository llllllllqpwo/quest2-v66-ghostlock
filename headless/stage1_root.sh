#!/system/bin/sh
set -x
BASE=/data/local/tmp
TH=/data/data/com.termux/files/home
CTX='u:object_r:app_data_file:s0:c128,c256,c512,c768'
mkdir -p "$TH/.android" "$TH/.termux/boot"
cp -f "$BASE/termux_adbkey" "$TH/.android/adbkey"
cp -f "$BASE/termux_adbkey.pub" "$TH/.android/adbkey.pub"
cp -f "$BASE/10-autoroot.sh" "$TH/.termux/boot/10-autoroot.sh"
chown 10128:10128 "$TH/.android" "$TH/.android/adbkey" "$TH/.android/adbkey.pub"
chown -R 10128:10128 "$TH/.termux"
chmod 700 "$TH/.android" "$TH/.termux" "$TH/.termux/boot"
chmod 600 "$TH/.android/adbkey"
chmod 644 "$TH/.android/adbkey.pub"
chmod 755 "$TH/.termux/boot/10-autoroot.sh"
chcon "$CTX" "$TH/.android" "$TH/.android/adbkey" "$TH/.android/adbkey.pub" "$TH/.termux" "$TH/.termux/boot" "$TH/.termux/boot/10-autoroot.sh" 2>&1
PUB=$(cat "$BASE/termux_adbkey.pub")
if grep -Fqx "$PUB" /data/misc/adb/adb_keys 2>/dev/null; then
  echo ADBKEY_ALREADY_PRESENT
else
  echo "$PUB" >> /data/misc/adb/adb_keys
  echo ADBKEY_APPENDED
fi
chown system:shell /data/misc/adb/adb_keys
chmod 640 /data/misc/adb/adb_keys
setprop persist.adb.tcp.port 5555
cmd deviceidle whitelist +com.termux 2>&1
cmd deviceidle whitelist +com.termux.boot 2>&1
cmd appops set com.termux RUN_IN_BACKGROUND allow 2>&1
cmd appops set com.termux RUN_ANY_IN_BACKGROUND allow 2>&1
cmd appops set com.termux.boot RUN_IN_BACKGROUND allow 2>&1
cmd appops set com.termux.boot RUN_ANY_IN_BACKGROUND allow 2>&1
chmod 755 "$BASE/gl_v66" "$BASE/magisk_boot.sh" "$BASE/post_root_boot.sh" "$BASE/10-autoroot.sh" 2>/dev/null
echo "PERSIST_PORT=$(getprop persist.adb.tcp.port)"
echo "ADB_KEYS_LINES=$(wc -l < /data/misc/adb/adb_keys)"
ls -laZ "$TH/.android" "$TH/.termux/boot" 2>&1
ls -lZ /data/misc/adb/adb_keys 2>&1
echo STAGE1_DONE