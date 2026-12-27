# Quest 2 v66 GhostLock (CVE-2026-43499) 移植运行记录

- 设备：Quest 2 `hollywood`，serial `<已隐去>`
- 固件：build `51052800074300150`（v66），内核 `4.19.157-01982-gdb6b2517838b`
- 运行时间：2026-12-27 21:32 左右（设备本地文件时间）
- 二进制：`gl_v66\exploit_gl_v66`（3,319,200 B，静态，aarch64，NDK r25c clang 14.0.7 编译）
  - SHA-256（Windows 侧核对）：`CB3D75C31FC93B72D80A3C46DEC851DD59C4EFEB8924D8BB4645BC1B83B6D891`
  - 源码：vm `/home/user/gl_v66/exploit_gl_v66.c`（设备端 `/data/local/tmp/gl_v66`）

## 1. v66 关键常量（由 vmlinux.elf 反汇编 + 设备实测校准）

| 项 | 值 |
|---|---|
| KIMAGE_TEXT_BASE | `0xffffff8008080000` |
| OFF_SCHEDULE (`__schedule`) | `0xf54f20` |
| OFF_INIT_TASK / OFF_INIT_CRED / OFF_INIT_STACK | `0x14bb300` / `0x14c9c90` / `0x14a0000` |
| OFF_SELINUX_STATE (enforcing 在 +1) | `0x16a28f8` |
| TASK_CRED | `0x7e0` |
| WAITER_DEPTH（do_futex 内 rt_waiter，实测 do_futex sp 深度 0x400、x29 0x250） | `0x318` |
| STAMP_DEPTH（do_ip_setsockopt sp 深度 0x3b0，copy_from_user 目标 sp+0x20） | `0x390` |
| STAMP_OFF(f) = STAMP_DEPTH − WAITER_DEPTH + f | `0x78 + f` |

setsockopt 链（实测）：`__arm64_sys_setsockopt` 0x50 → `sock_common_setsockopt` 0x10 →
`udp_setsockopt` 0x10 →（level=IPPROTO_IP 直接跳转）`ip_setsockopt` 0x30 →
`do_ip_setsockopt`（sub sp,#0x190）。此前静态估算的 0x3b0 多算了 `udp_lib_setsockopt` 的 0x20，
被设备 calibrate 模式（`./gl_v66 cal`）纠正：sys_futex 0x1f0、do_futex 0x400/0x250、
do_ip_setsockopt 0x3b0/0x280 全部与预期吻合。

## 2. 泄漏校验（`./gl_v66 leak`，设备实测）

- KASLR slide 直方图：`0x170fc00000` ×17876，`0x170fa00000` ×2866（后者为 hot[] 负票），
  `0x1710a00000` ×30 → text `0xffffff9717c80000`。
- v3（PERF_COUNT_SW_CONTEXT_SWITCHES 采样）拿到 0 条样本（该内核/环境不可用），自动回退 v2。
- v2（nanosleep 循环 + CPU_CLOCK 采样，__schedule 窗口内 x25）：`current = 0xffffffcf8b6c8000`，
  52/52 命中且 x25==x20。下一次运行得到 `0xffffffcf0c5a8000`（同 boot 新进程，任务结构地址不同属正常）。

## 3. 实机 root 流程日志（`./gl_v66 root`，原文）

```
leak-start
leak-done
run mode=0 cur=0xffffffcf0c5a8000 text=0xffffff9717c80000
r1-start
r1-done
r1-verified
r2-start
r2-done
r2-verified
fork-pid=5974
child-exec
wait4-done
main-exit
```

- r1（`*(selinux_state)=init_stack`）后程序读到 enforcing=0，记 `r1-verified`；
- r2（`*(current+0x7e0)=init_cred`）后 `geteuid()==0`，记 `r2-verified`；
- 随后 `clone(SIGCHLD)` 得到 pid 5974，子进程 exec `/system/bin/sh`（记 `child-exec`），
  父进程 wait4 返回（`wait4-done`）并退出（`main-exit`）。
- **但**这次 adb 会话随即断开，8 秒后重连，`boot_id` 由 `860a5aa0-07fd-48d9-b88f-755d72a4793d`
  变为 `1b65dd90-deb9-4704-ad3a-60a75c913d6d`（uptime 仅数秒）→ 设备发生了重启。
- 重启后：`/sys/fs/selinux/enforce`=1，`id`=uid 2000(shell)，`/data/local/tmp/rootproof` 不存在，
  `gl_v66.out` 为空（stdout 重定向文件未 fsync，重启丢数据）；仅 `gl_v66.log`（每行 fsync）保留。

## 4. 结论与未决问题

- 已确认：GhostLock 的两笔主写（SELinux permissive、`geteuid()==0`）在同一 boot 内连续两次 stage 都生效。
- 未确认：root 未持久化，子进程的 `touch /data/local/tmp/rootproof` 结果没留下来；
  重启发生在 `main-exit` 前后（时间上紧挨着全套日志写完之后），尚不清楚是——
  1) 子进程 exec 后 / 主进程退出时，多个 stage 遗留的悬垂 `pi_blocked_on` waiter 被销毁/使用引发内核崩溃；
  2) r2 附带写污染了 `init_cred+8`（gid 字段），子进程 `setresgid/setresuid/exec` 路径异常；
  3) 其它内核数据结构（stage 留下的 rt_mutex/pi_waiters 树）在 exit_group 清理时崩溃。
- 重启后当前设备已回到干净状态（Enforcing、shell 2000、新 boot_id）。
- 本轮在检测到设备重启后已按系统保护要求停止对该设备的后续命令，未再尝试第二次运行。