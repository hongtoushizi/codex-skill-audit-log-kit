# Codex Skill Audit Log Kit

一个纯 Python 标准库的本地审计日志示例，用来演示：

- JSONL 事件只追加；
- 计划、确认、执行和验证分别留证；
- 从事件重放当前状态和安全下一步；
- 拒绝常见敏感字段；
- 从未完成的最后一行恢复；
- 用哈希链发现历史事件被修改。

## 快速开始

```bash
python3 audit-log-skill/scripts/audit_log.py run-demo ./demo-run
python3 audit-log-skill/scripts/audit_log.py timeline ./demo-run
python3 audit-log-skill/scripts/audit_log.py status ./demo-run
python3 audit-log-skill/scripts/audit_log.py verify-log ./demo-run
```

模拟执行失败：

```bash
python3 audit-log-skill/scripts/audit_log.py run-demo ./failed-run --fail-at execute
python3 audit-log-skill/scripts/audit_log.py status ./failed-run
```

## 测试

```bash
python3 -m unittest discover -s tests -v
```

## 安全说明

示例不访问网络，不执行真实 GitHub 或公众号操作。哈希链用于发现本地日志变化，不代表第三方时间戳、签名或不可抵赖证明。
