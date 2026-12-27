# Quest 2 v66 GhostLock Root（Horizon OS `51052800074300150`）

Meta Quest 2（`hollywood`）Horizon OS v66 的 **GhostLock（CVE-2026-43499）** 4.19 内核移植 + 完全无线的开机自动 root 链路（Termux:Boot → 本地 adb → 内核利用 → `rootd` 常驻 → Magisk su/模块/Zygisk），另附一个 **电池旁路充电** Magisk 模块（[`magisk_modules/`](magisk_modules)）。

| 项 | 值 |
| --- | --- |
| 设备 | Meta Quest 2 `hollywood`（serial 用 `adb devices` 查看，脚本通过 `-Serial` 传入） |
| 固件 | Horizon OS v66，incremental `51052800074300150` |
| 内核 | `4.19.157-01982-gdb6b2517838b`（clang 12.0.7） |
| 指纹 | `oculus/hollywood/hollywood:12/SQ3A.220605.009.A1/51052800074300150:user/release-keys`，slot `_b`，bootloader locked |

## 当前验证结果

`Run-HeadlessRootTest.ps1 -Mode VerifyAuto` 已在开机自动流程上完整通过（[`docs/verification-headless-20261228-005353-summary.txt`](docs/verification-headless-20261228-005353-summary.txt)）：

```text
result=PASS
mode=VerifyFullAuto
zygote_auto_result=restarted
zygote_auto_restarted=True
reboot_detected=False
offline_during_test=False
su_shell_ok=True
su_termux_ok=True
native_bridge=libzygisk.so
zygote_maps_has_libzygisk=True
zygisk_load_success_log=True
gl_v66_alive=True
magiskd_alive=True
zygote64_alive=True
system_server_alive=True
stable_seconds=181
```

该次启动（boot `ce9fe6be-2fed-40a2-b903-cdfa67aee3f7`）的实际链路：

1. Termux:Boot 执行 `10-autoroot.sh`，通过本机 `adb 127.0.0.1:5555` 以 shell uid 启动 `gl_v66 root`。
2. `rootd` 启动，SELinux 变为 Permissive，以 uid=0 执行 `post_root_boot.sh`。
3. `magisk_boot.sh` 完成 Magisk 引导，`magiskd` 存活，`su` 在 adb shell 和 Termux 中均返回 `uid=0(root)`。
4. `post_root_boot.sh` 自动执行 `ctl.restart zygote`：旧 `zygote64=770` → 新 `zygote64=5550`，新 zygote 的 maps 确认包含 `/system/lib64/libzygisk.so`，Magisk 日志出现 `zygisk64: load success`。
5. 之后 181 秒稳定性监控中无断连、无重启，zygote64/system_server/gl_v66/magiskd 全部存活。

## 漏洞与利用概要

- **漏洞**：`remove_waiter()` 在 requeue-PI 回滚路径误清 `current->pi_blocked_on` 而不是 `waiter->task->pi_blocked_on`，waiter 带着悬垂 `pi_blocked_on` 返回用户态；4.19 已 EOL，无补丁。
- **利用链**（基于 thyme 的 4.19.157 `exploit_gl12.c` 移植）：
  1. EDEADLK staging 让 W 线程带悬垂 waiter 返回用户态；
  2. W 零系统调用等待，随后 `setsockopt(IPPROTO_IP, MCAST_BLOCK_SOURCE=43, buf, 0x108)` 把 `struct group_source_req` 拷到内核栈，覆盖悬垂 `rt_mutex_waiter`；
  3. H_B 对该 waiter 所属 Bf 执行 `FUTEX_LOCK_PI`，触发 chain-walk → `rt_mutex_dequeue` → `rb_erase_cached`：主写 `*(child) = pc`，附带写 `*(pc & ~3 + 8) = child`；
  4. r1：`*(selinux_state) = init_stack`（低 16 位 0 → enforcing 归零 → Permissive）；r2：`*(current + TASK_CRED) = init_cred`（`geteuid()==0`）；
  5. fork 子进程 `setresgid/setresuid(0,0,0)` 后 exec sh 写 `rootproof.txt` 并 `sync`，同时 clone 一个脱离会话的 `rootd`（轮询 `/data/local/tmp/rootcmd.sh` → `rootout`）；父进程让 W 线程转入 `pause` 并永久 `sleep` 常驻，避免 `exit_group` 清理触碰伪造的 rt_mutex waiter 树引发 kernel panic。
- **泄漏**：perf `PERF_COUNT_SW_CPU_CLOCK` 采样求 KASLR slide（2 MiB 对齐）；`__schedule` 窗口内 `x25`（`sp_el0`）泄漏 `current`（v3 `CONTEXT_SWITCHES` 在 v66 拿到 0 样本，自动回退 v2）。
- **模式**：`./gl_v66 leak`（只泄漏）、`cal`（perf SP/X29 栈深度校准）、`root`（默认）、`rootd`。

### v66 常量（由 `vmlinux.elf` 反汇编 + 设备 perf 校准双重确认）

`KIMAGE_TEXT_BASE = 0xffffff8008080000`

| 名称 | v66 值 | 说明 |
| --- | --- | --- |
| `OFF_SCHEDULE` | `0xf54f20` | `__schedule`，+0x50 `mrs x25, sp_el0`，+0x60 `ldr x20,[x19,#0x970]` |
| `OFF_INIT_TASK` | `0x14bb300` | `init_task` |
| `OFF_INIT_CRED` | `0x14c9c90` | `init_cred`（uid/euid=0） |
| `OFF_INIT_STACK` | `0x14a0000` | `init_stack`（低 16 位 0，用于 r1 写值） |
| `OFF_SELINUX_STATE` | `0x16a28f8` | `selinux_state`，enforcing 在 +1 |
| `TASK_CRED` | `0x7e0` | `task_struct->cred` |

### v66 栈几何（静态推导 + `./gl_v66 cal` 实机校准）

| 阶段 | 栈内深度 |
| --- | --- |
| EL0 异常入口帧 `S_FRAME_SIZE` | `0x140` |
| 系统调用入口（`el0_svc_handler` 0x10 + `el0_svc_common` 0x30） | `0x180` |
| `__arm64_sys_futex`（0x70）→ `do_futex` 入口 | `0x1f0` |
| `do_futex`（`stp x29,x30,[sp,#-0x60]!; sub sp,#0x1b0`） | sp `0x400`，x29 `0x250`，`rt_waiter` 在 `0x318` → **WAITER_DEPTH=0x318** |
| setsockopt 链 → `do_ip_setsockopt`（`sub sp,#0x190`） | sp `0x3b0`，x29 `0x280` |
| `MCAST_BLOCK_SOURCE` 分支 `copy_from_user` 目标 `sp+0x20` | **STAMP_DEPTH=0x390** |

`STAMP_OFF(f) = STAMP_DEPTH − WAITER_DEPTH + f = 0x78 + f`；waiter 字段：`pc 0x00`、`rb_right 0x08`、`rb_left 0x10`、`task 0x30`、`lock 0x38`、`prio 0x40`、`deadline 0x48`。

## 目录结构

```text
.
├── exploit_gl_v66.c            # GhostLock v66 完整源码（v8.1）
├── exploit_gl_v66              # aarch64 静态二进制（3,323,920 B，SHA256 0faedfda...8e77）
├── build.sh                    # NDK 静态编译脚本
├── Run-GhostLockV66.ps1        # 首次 root 流程脚本（Query 只读 / Run 运行 exploit）
├── Setup-HeadlessRoot.ps1      # 开机自动 root 链路：只读检查(Check) / 幂等部署(Deploy)
├── Run-HeadlessRootTest.ps1    # 验证脚本（Full/AutoRootOnly/ActivateZygisk/VerifyAuto/Query）
├── headless/
│   ├── 10-autoroot.sh          # Termux:Boot 开机脚本（每 boot 防重、等 boot_completed、本机 adb 启动 gl_v66）
│   ├── post_root_boot.sh       # root 后引导 Magisk + 自动 Zygisk（pending/last_boot/blocked 状态机）
│   ├── magisk_boot.sh          # Magisk v30.7 引导脚本（tmpfs 挂载、magiskpolicy、post-fs-data/service/boot-complete）
│   ├── stage1_root.sh          # 一次性：部署 Termux 脚本、adb 公钥、persist.adb.tcp.port=5555 等
│   ├── run_magisk_now.sh       # 手动立即跑一次 magisk_boot.sh
│   ├── termux_adbkey(.pub)     # Termux 本地 adb 密钥对（不随仓库分发；首次 Deploy 用 adb keygen 自动生成）
│   ├── termux.apk              # Termux
│   ├── termux-boot.apk         # Termux:Boot
│   └── magisk.apk              # Magisk v30.7（含 Meta Quest Zygisk 修复的 fork，Manager 包名 com.singularity.magisk）
├── magisk_modules/
│   ├── battery_bypass/         # 电池旁路充电模块源码（module.prop / service.sh / worker.sh / selftest.sh / uninstall.sh）
│   ├── battery_bypass_v1.0.zip # 可直接安装的模块包
│   └── README.md
├── docs/
│   ├── ghostlock_v66_result.md
│   ├── ghostlock_v66_run2_analysis.md
│   └── verification-headless-20261228-005353-summary.txt
└── tools/                      # vmlinux / kallsyms 离线分析小工具（Python + capstone）
```

## 开机链路

```text
Termux:Boot
  -> ~/.termux/boot/10-autoroot.sh
     -> 本机 adb 127.0.0.1:5555（Termux 内置 adb，UID 2000 shell）
        -> /data/local/tmp/gl_v66 root（内核利用，SELinux Permissive）
           -> rootd 常驻命令通道（/data/local/tmp/rootd.pid、rootcmd.sh、rootout）
              -> /data/local/tmp/post_root_boot.sh
                 -> /data/local/tmp/magisk_boot.sh
                    -> Magisk（su、模块、Zygisk native bridge）
                 -> 带保护的自动 zygote 重启
                    -> 新 zygote 加载 libzygisk.so（Zygisk 生效）
```

- **`10-autoroot.sh`**：读 `/proc/sys/kernel/random/boot_id`，用 `~/.autoroot.boot_id` + 按 boot_id 的锁目录做每 boot 只执行一次；等 `sys.boot_completed=1` 再等 25 秒；连接 `127.0.0.1:5555` 并校验本地/远端 boot_id 一致；`setsid ./gl_v66 root >/dev/null 2>&1 </dev/null &` 启动；等 `rootd.pid` 就绪后队列 `post_root_boot.sh`。
- **`post_root_boot.sh`**：自动 Zygisk 用三个状态文件防循环——`/data/local/tmp/zygote_auto.last_boot`（本 boot 已尝试）、`zygote_auto.pending`（重启前写入，确认新 zygote maps 含 `libzygisk.so` 才删除）、`zygote_auto.blocked`（上一 boot 的 pending 未清才创建并跳过自动重启）。成功写 `zygote_auto.state`：`ok boot=<id> old_zygote=<pid> new_zygote=<pid> time=<date>`；汇总在 `/data/local/tmp/headless_status.txt`（`zygote_auto=restarted` 表示成功）。
- **`magisk_boot.sh`**：从 `magisk.apk` 解出 `magisk64/magiskboot/magiskinit/magiskpolicy/busybox` 等，在 `/debug_ramdisk` 挂 tmpfs、`magiskpolicy --live --magisk` 注入 `magisk` 域、驱动 `--post-fs-data` / `--service` / `--boot-complete`，写入 `zygisk=1`，并禁用 OTA 相关组件。

## 使用方法

以下命令在 Windows + Windows PowerShell 5.1 下验证通过（adb 默认路径 `C:\platform-tools\adb.exe`，可用 `-Adb` / `-Serial` 覆盖）。

### 1. 首次 root（一次性，由设备所有者本人执行）

`Run-GhostLockV66.ps1 -Mode Run` 会向设备推送并运行 `./gl_v66 root`（内核漏洞利用，成功后 `gl_v66` 常驻不退出）：

```powershell
# 只读状态快照
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run-GhostLockV66.ps1 -Mode Query
# 完整 root 流程（会运行 exploit）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run-GhostLockV66.ps1 -Mode Run
```

成功标志：`/data/local/tmp/rootproof.txt` 含 `uid=0(root)`，`/data/local/tmp/rootd.pid` 存在。日志在 `logs\run-<时间戳>\`。

### 2. 部署开机自动 root 链路（幂等，不运行 exploit、不重启）

要求当前 boot 已有 root（`su -c id` 返回 `uid=0`）：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Setup-HeadlessRoot.ps1 -Mode Check
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Setup-HeadlessRoot.ps1 -Mode Deploy
```

仓库不携带 adb 密钥：首次 `Deploy` 会在 `headless\` 下用 `adb keygen` 自动生成 `termux_adbkey` / `termux_adbkey.pub` 并授权给设备。`Deploy` 按 SHA256 跳过未变化的文件；若 Termux / Termux:Boot / Magisk Manager 尚未安装，加 `-InstallMissingApps` 自动安装仓库 `headless\` 里的 APK。部署内容：`gl_v66`、`magisk_boot.sh`、`post_root_boot.sh`、`magisk.apk`、Termux:Boot 的 `10-autoroot.sh` 与 adb 密钥、`/data/misc/adb/adb_keys` 公钥、自检模块 `/data/adb/modules/selftest`、`persist.adb.tcp.port=5555`。

### 3. 重启并验证完整自动链路

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run-HeadlessRootTest.ps1 -Mode VerifyAuto
```

期望摘要包含 `zygote_auto_result=restarted`、`su_shell_ok=True`、`su_termux_ok=True`、`zygote_maps_has_libzygisk=True`、`zygisk_load_success_log=True`、`stable_seconds>=180`、`result=PASS`。脚本会做 180 秒稳定性监控，结果写入 `logs\headless-<时间>\summary.txt`。

其他模式：`-Mode Query`（只读快照）、`-Mode Full`、`-Mode AutoRootOnly`、`-Mode ActivateZygisk`（当前 boot 临时手动激活 Zygisk，自动流程被 `blocked` 跳过时才需要）。

### 设备端关键路径

- `/data/local/tmp/gl_v66`（SHA256 `0faedfda08cd8539c1be4c443502446d10dddf2bf47762ca61cd76ae1a0d8e77`）
- `/data/local/tmp/magisk.apk`、`/data/local/tmp/magisk_boot.sh`、`/data/local/tmp/post_root_boot.sh`
- `/data/data/com.termux/files/home/.termux/boot/10-autoroot.sh`
- `/data/data/com.termux/files/home/.android/adbkey`、`adbkey.pub`
- `/data/misc/adb/adb_keys`
- `/data/adb/modules/selftest/`（自检模块，写 `/data/local/tmp/module_post_fs_data.log`、`module_service.log`）
- 状态/日志：`/data/local/tmp/headless_status.txt`、`post_root_boot.log`、`zygote_auto.log`、`zygote_auto.state`、`/cache/magisk.log`

## 电池旁路充电模块（`battery_bypass`）

位置：`magisk_modules/battery_bypass/`，已打包 `magisk_modules/battery_bypass_v1.0.zip`，详见 [`magisk_modules/README.md`](magisk_modules/README.md)。

- 通过 `/sys/class/power_supply/main/force_main_fcc` 限制主路充电电流实现 **USB 供电、电池不充电** 的旁路效果，带迟滞：
  - 电量 **≥70%**：`force_main_fcc = 50000`（50 mA，充电硬件最低非零档；≤10000 会归零并切断 USB 输入电流，所以不用更低值）
  - 电量 **≤50%**：`force_main_fcc = 1800000`（正常充电，充回 70% 自动再切旁路）
  - 50%–70% 之间保持当前模式；每 5 秒轮询一次，写后回读校验，异常时自愈重写；`service.sh` 启动前与 worker 退出/卸载时都会先恢复 `1800000`（fail-safe）。
- 安装（任选其一）：

```powershell
adb -s <serial> push magisk_modules\battery_bypass_v1.0.zip /data/local/tmp/
adb -s <serial> shell "su -c 'magisk --install-module /data/local/tmp/battery_bypass_v1.0.zip'"
# 或手动解压到 /data/adb/modules/battery_bypass/
```

安装后重启（或手动执行模块 `service.sh`）生效。日志 `/data/local/tmp/battery_bypass.log`，pid `/data/local/tmp/battery_bypass.pid`。

- 自测：`su -c 'sh /data/adb/modules/battery_bypass/selftest.sh'`（用假 capacity 文件 `/data/local/tmp/bp_test_cap` 走状态机 82→69→51→50→60→69→70，输出 fcc/电流与日志，退出时恢复 1800000）。

## 已知行为与排障

1. **绝不要重启、停止或杀死 `adbd`**  
   `gl_v66` 与 `adbd` 位于同一 `/uid_0/pid_<adbd>` cgroup，重启 adbd 会杀死 `gl_v66` 并触发 GhostLock 清理 panic。也不要 `kill -9 gl_v66`。

2. **带 root 状态重启时出现 `kernel_panic,bug` 是已知关机期现象**  
   系统关机流程杀 `gl_v66` 线程时，`futex_lock_pi -> remove_waiter -> rt_mutex_adjust_prio_chain` 会触发 BUG/panic；设备仍正常重启进入新 boot。自动 Zygisk 用 `pending/last_boot/blocked` 状态机判断，不依赖 `ro.boot.bootreason`。日常不要在 root 存活时重启。

3. **Zygote 服务名是 `zygote`，不是 `zygote64`**  
   正确命令：`runcon u:r:init:s0 setprop ctl.restart zygote`；`ctl.restart zygote64` 会报找不到服务。

4. **自动 Zygisk 被 `blocked` 锁住**  
   先确认不是反复崩溃，再清除状态并重启：

   ```powershell
   & 'C:\platform-tools\adb.exe' -s <serial> shell "su -c 'rm -f /data/local/tmp/zygote_auto.blocked /data/local/tmp/zygote_auto.pending'"
   ```

5. **`rootd` 上下文限制**  
   `rootd` 初始上下文 `u:r:kernel:s0`，不能直接执行 `pm/am/dumpsys/setprop`；脚本通过 `runcon u:r:shell:s0` 执行 shell 命令、通过 `runcon u:r:init:s0` 执行 `setprop ctl.restart zygote`。

6. **重启后 adb 可能短暂掉线**，等 8–10 秒重连即可。

## 注意

- 仅用于本人设备的安全研究与自用调试；仅匹配 Quest 2 v66 `51052800074300150` / 内核 `4.19.157-01982-gdb6b2517838b`，其他固件/机型偏移不同，直接使用会 panic。
- 漏洞利用会留下被污染的内核 PI 状态，进程常驻期间不要退出 `gl_v66`；一切「优雅退出/关机」都会触发 panic（不影响下次启动）。

## 参考

- CVE-2026-43499：`rtmutex: Use waiter::task instead of current in remove_waiter()`（4.19 EOL，无补丁）；writeup：<https://nebusec.ai/buglist/CVE-2026-43499/>
- 4.19.157 参考移植：thyme `exploit_gl12.c`
- `docs/` 为实机运行记录；`tools/` 为基于固件 `vmlinux.elf` / `kallsyms.json` 的偏移推导脚本（capstone；通过环境变量 `VMLINUX_ELF` / `KALLSYMS_JSON` 指定文件，默认读当前目录同名文件）