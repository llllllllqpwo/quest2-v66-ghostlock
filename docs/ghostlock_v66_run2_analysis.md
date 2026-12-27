# GhostLock v66 第 2 次实机运行分析（2026-12-27 21:39:43）

## 运行结果

- 脚本：`Run-GhostLockV66.ps1 -Mode Run`（Windows PowerShell 5.1），日志目录 `gl_v66\logs\run-20261227-213943`
- 启动前 boot_id：`1b65dd90-deb9-4704-ad3a-60a75c913d6d`
- 设备在 launch +4s（21:39:48）掉线，21:40:00 重连；重启后 boot_id：`a4317b19-7b12-4876-ad8f-a1887b1b6b7e`
- 重启原因：`ro.boot.bootreason=kernel_panic,bug`
  - `persist.sys.boot.reason.history`：
    - `kernel_panic,bug,1798378798`（本次）
    - `kernel_panic,fatal_exception,1798378359`（上一轮 21:32）
    - `reboot,shell,1798377182`（更早一次）
- 设备侧日志（`post-gl_v66.log`，重启后已拉回）：

```
leak-start
leak-done
run mode=0 cur=0xfffffff4cae13b00 text=0xffffffa406a80000
r1-start
```

即：泄漏完成，进入 r1（SELinux 写入）stage 后、`r1-done` 之前发生内核 panic（bug）。

## 对比第 1 次运行（21:32，旧二进制）

- 第 1 次：r1-verified、r2-verified、fork 子进程 exec、wait4-done、main-exit，之后 kernel panic（`fatal_exception`）。
- 第 2 次：r1 stage 内就 kernel panic（`bug`）。
- 说明当前 stage 的成功具有非确定性：两次 panic 的 bootreason 类型不同（bug vs fatal_exception），需要更细的阶段标记定位是 requeue、stamp 还是 H_B 触发/链遍历哪一步崩的。

## 重启后状态（安全查询）

- `ENFORCE=1`、`uid=2000(shell)`、`boot_id=a4317b19-...`，无 `rootproof`/`rootd.pid`。
- 注意：重启后 `/data/local/tmp/gl_v66` 与 `gl_v66.log` 一度消失（f2fs 回滚/清理特征），所以每次 Run 必须重新 push（脚本已这样做）。

## 本次改进（已写入交付物）

1. `exploit_gl_v66`（sha256 `8204814EE040652CA5D6A7499EEED308E7A2F7BBCA568EF83F50ABE198A16582`）
   - run_stage 增加逐阶段 fsync 标记：
     `s<n>:W-stack`（记录 stack/lock/pc/right/task 地址）、`s:ready`、`s:t1-blocked`、`s:requeue1`、`s:W-returned`、`s:t2-done`、`s:stamped`、`s:pre-trigger`、`s:post-trigger`
   - 默认 `GL_HOLD=20` 秒（脚本也默认传 20）。
2. `Run-GhostLockV66.ps1`
   - 监控循环里一旦发现 `rootd.pid`，立刻（在 20 秒 hold 窗口内）执行 root 通道测试并拉取 `rootproof.txt`，不再等到主进程退出后再测；
   - root 通道命令增加读取 `rootproof.txt`、`/sys/fs/pstore`、`/proc/last_kmsg` 的尝试；
   - summary 增加 `live_root_tried`、`live_rootout_has_uid0` 等字段。

## 下一步请执行

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run-GhostLockV66.ps1 -Mode Run
```

跑完后告知，读取新的 `logs\run-*\transcript.log`（重点看 `gl_v66.log` 停在哪条 `s:` 标记）。