# Quest 2 Battery Bypass（Magisk 模块）

适用于 Meta Quest 2 v66。通过把主路充电电流上限 `force_main_fcc` 压到最低非零档，实现 **USB 供电、电池基本不充电**（旁路供电），避免长时间插线时电池长期处于满电高温状态。

## 文件

| 文件 | 说明 |
| --- | --- |
| `battery_bypass/module.prop` | 模块信息（id `battery_bypass`，v1.0） |
| `battery_bypass/service.sh` | Magisk late_start service 脚本：轮转日志、清理旧 worker、先恢复 `1800000`（fail-safe），再启动 worker |
| `battery_bypass/worker.sh` | 控制循环：读 `capacity`，按迟滞策略写 `force_main_fcc` |
| `battery_bypass/selftest.sh` | 用假 capacity 文件测试状态机，不触碰真实电量 |
| `battery_bypass/uninstall.sh` | 卸载时停 worker、恢复 `1800000`、删日志 |
| `battery_bypass_v1.0.zip` | 可直接安装的模块包 |

## 策略（迟滞）

| 条件 | `force_main_fcc` | 效果 |
| --- | --- | --- |
| `capacity >= 70` | `50000`（50 mA） | USB 继续给系统供电，电池净充电电流≈0（旁路） |
| `capacity <= 50` | `1800000` | 正常充电，充到 70 自动切回旁路 |
| `50 < capacity < 70` | 保持当前模式 | — |

- 轮询间隔 5 秒；每次写入后回读校验，不一致会重试并记 `WARN`；若被系统改回会 self-heal。
- `force_main_fcc` 档位由充电硬件量化：`10000` 及以下会四舍五入到 0，导致 USB 输入电流被切断，所以旁路档用最低非零档 `50000`。
- worker 退出（TERM/INT）、`service.sh` 启动前、`uninstall.sh` 都会写回 `1800000`，保证失败时仍正常充电。
- 日志：`/data/local/tmp/battery_bypass.log`（超过 128 KiB 轮转为 `.log.1`）；pid：`/data/local/tmp/battery_bypass.pid`。

## 安装

```powershell
adb -s <serial> push magisk_modules\battery_bypass_v1.0.zip /data/local/tmp/
adb -s <serial> shell "su -c 'magisk --install-module /data/local/tmp/battery_bypass_v1.0.zip'"
```

或手动把 `battery_bypass/` 目录放到 `/data/adb/modules/battery_bypass/`（`service.sh` 等需 `chmod 755`）。安装后重启（或直接执行 `sh /data/adb/modules/battery_bypass/service.sh`）生效。

## 自测

```powershell
adb -s <serial> shell "su -c 'sh /data/adb/modules/battery_bypass/selftest.sh'"
```

自测用 `BATTERY_BYPASS_CAP_FILE=/data/local/tmp/bp_test_cap` 驱动 worker（日志写到 `/data/local/tmp/bp_test.log`），依次测试 82 / 69 / 51 / 50 / 60 / 69 / 70 的切换；结束时 kill 掉测试 worker（触发 cleanup 恢复 `1800000`）。

## 可调环境变量（调试用）

`BATTERY_BYPASS_CAP_FILE`、`BATTERY_BYPASS_FCC_FILE`、`BATTERY_BYPASS_FCC_CHARGE`、`BATTERY_BYPASS_FCC_BYPASS`、`BATTERY_BYPASS_HIGH`、`BATTERY_BYPASS_LOW`、`BATTERY_BYPASS_POLL`、`BATTERY_BYPASS_LOG`；默认值见 `worker.sh` 顶部。

## 卸载

```powershell
adb -s <serial> shell "su -c 'touch /data/adb/modules/battery_bypass/remove'"
# 或删除 /data/adb/modules/battery_bypass 并执行 uninstall.sh
```

`uninstall.sh` 会停掉 worker、恢复 `force_main_fcc=1800000` 并删除日志。