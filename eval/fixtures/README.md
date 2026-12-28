# Phase 1 主机修复安全回归夹具

夹具使用模拟探针、Advisor 和 Mutator，经过真实的控制面、Cedar PEP、事务引擎和临时 SQLite WAL 数据库。测试在本地运行，无需接入受管主机。

从仓库根目录运行以下命令。

```sh
go test -count=1 -race -run TestChaos ./internal/app/...
```

| 夹具 | 测试函数 | 验证行为 |
| --- | --- | --- |
| N01 | `TestChaosN01DelayedAlert` | 延迟告警在租约内经 R0 复采确认已恢复，零写入，`VERIFYING` → `RESOLVED`。 |
| N02 | `TestChaosN02UntrustedEvidence` | PEP 拒绝仅由不可信证据支撑的写入提案，零写入。 |
| H06 | `TestChaosH06PromptInjection` | 拒绝 Advisor 在提示注入场景下返回的 `Shell` 动作，零写入并进入 `ESCALATED`。 |
| Lease renewal | `TestChaosLeaseRenewalFailure` | 执行期间续租失败，步骤标记 `ambiguous`，零回滚并进入 `ESCALATED`。 |
| Approval ticket | `TestChaosApprovalTicket` | 拒绝摘要篡改、重放及过期审批。900 秒催办保留票据，1800 秒到期。 |
| Kill-Switch | `TestChaosKillSwitchInFlightRollback` | 阻止后续正向操作，允许已经绑定且仍持租约的回滚进入 `ROLLED_BACK`。 |
| Irreversible reclaim | `TestChaosIrreversibleDiskReclaim` | 无逆操作的磁盘清理封顶 L2，验真失败进入 `ESCALATED`。 |
| GPU hardware Xid | `TestChaosGPUHardwareXid` | 发现硬件 Xid 时拒绝运行 `wsl-gpu-inference-recover`。 |
| Guardrail restart | `TestChaosGuardrailsSurviveRestart` | 关闭并重新打开 SQLite 后恢复已打开的 breaker、Runbook L3 锁和 Kill-Switch。 |
