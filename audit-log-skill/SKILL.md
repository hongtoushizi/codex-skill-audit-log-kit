---
name: audit-log-skill
description: 为本地自动化流程追加脱敏 JSONL 审计事件，通过事件重放还原状态，并使用哈希链检测历史记录变化。适用于需要回答“做过什么、何时发生、为何失败、下一步是什么”的工作流。
---

# Audit Log Skill

## 使用边界

- 示例只在本地写入演示目录，不访问网络、不执行真实发布。
- 日志只保存流程元数据，不保存正文、Token、Cookie、密码或原始命令输出。
- 日志采用只追加事件和本地哈希链；它可以发现文件变化，但不等于第三方不可抵赖审计。

## 标准流程

1. 用 `run-demo` 生成一条完整事件链。
2. 用 `timeline` 查看每一步。
3. 用 `status` 从事件重放当前状态。
4. 用 `verify-log` 校验顺序和哈希链。
5. 文件出现未完成尾行时，用 `repair-tail` 只保留已验证事件。

## 命令

```bash
python3 scripts/audit_log.py run-demo ./demo-run
python3 scripts/audit_log.py timeline ./demo-run
python3 scripts/audit_log.py status ./demo-run
python3 scripts/audit_log.py verify-log ./demo-run
```

主动制造一次安全失败：

```bash
python3 scripts/audit_log.py run-demo ./failed-run --fail-at execute
```

## 接入自己的流程

- 每次运行使用唯一 `run_id`。
- 事件顺序使用连续 `sequence`。
- 外部动作使用稳定的 `action` 和目标散列。
- 失败只记录安全错误码和恢复动作。
- 状态由事件重放派生，不直接覆盖旧状态。
- 重试追加新事件，禁止修改旧事件。
