# Security Scanner 紧凑运行路由

> 激活时只读 `SKILL.md` 和本文件。需要细则时按标题定位 `orchestration/orchestrator.md` 对应小节，分段读取。

## 初始化

1. `SKILL_ROOT` 是入口文件的真实父目录。以调用目录解析目标 `TARGET_ROOT`。目录目标的默认 `REPORT_ROOT` 是其下的 `security-reports`，包文件则用其父目录下的同名目录。
2. `AGENT` 取 `pi`、`opencode`、`dsh`、`codex` 或 `claude-code`。按实际授权填写 `CAPABILITIES`，逗号分隔。必需项为 `command,read_target,read_skill,write_report`。支持子会话才加 `subagent`。缺少任一必需能力时，客户端标明 `BLOCKED`。有写入权限时保存诊断，否则终端仅显示一行原因。
3. 执行 `SKILL.md` 的 `pi_preflight.py` 命令，结果写 `$REPORT_ROOT/pi-preflight.json`。使用 `python3 -B` 或设置 `PYTHONDONTWRITEBYTECODE=1`，避免规则目录出现缓存文件。
4. 默认 `scan_profile=redline-full`。非法 profile 立即停止。

终端每个 Phase 最多一行，最终最多八行。完整 JSON、文件清单、findings、报告正文及工具 stdout/stderr 只写入 `REPORT_ROOT`，不得回显或整文件读取。

## SKILL 只读执行边界

扫描期间，`SKILL_ROOT 及其所有子路径均为只读输入`。客户端和脚本不得修改、创建、删除或重命名其中的文件，也不得改权限或运行 Git、补丁、格式化或代码生成命令。输出和缺陷诊断只写入外部 `REPORT_ROOT`。其真实路径若等于 `SKILL_ROOT` 或位于其中，立即 `BLOCKED`。禁止用临时文件、软链接或 `../` 绕过。生产环境须强制只读。

Phase -1 使用 `verify_skill_integrity.py snapshot --skill-root "$SKILL_ROOT" --output "$REPORT_ROOT/skill-integrity-baseline.json"` 建立外部基线；每个 Phase 边界使用 `verify_skill_integrity.py verify --skill-root "$SKILL_ROOT" --baseline "$REPORT_ROOT/skill-integrity-baseline.json" --output "$REPORT_ROOT/skill-integrity-<phase>.json"` 校验。返回 6 时立即停止，且不得自动恢复或覆盖变化文件。快照只用于检测变化。

## 按 Phase 加载

| Phase | 按需加载 | 主要结果与断点 |
|------|------------|-----------------|
| -1 依赖预检 | `references/dependency-check.md` | `pi-preflight.json`、依赖状态 |
| -0 输入物化 | SRPM 只在用户授权且宿主隔离后加 `--allow-prep --isolated-prep`。基础命令 `package_materializer.py --target "$TARGET_ROOT" --report-dir "$REPORT_ROOT" --output-json "$REPORT_ROOT/materialization.json"`；异常时读 orchestrator 的“Phase -0”小节 | `materialization.json` |
| 0 文件分类 | `orchestration/reconnaissance.md`、`directory_inventory.py`（普通目录，传入 `--profile "$SCAN_PROFILE"`）、`normalize_shards.py`、`validate_shards.py`、`summarize_scan_plan.py` | `scan-plan.summary.json`、分片校验结果、路径清单 |
| 1/1.5 扫描 | 调用 `resolve_scanners.py`。只读取当前维度的 `meta.yaml`、`scanner.md`、声明的非 `tool` 资料和 `references/finding-schema.md` | `scanner-registry-plan.json`、`findings/findings-<dim>.json` |
| 2 裁决 | `references/verdict-rules.md`、`references/finding-schema.md` | `findings-combined.json` |
| 3 报告 | `orchestration/reporter.md`、报告清单和当前模板。A3b 才读取条款与映射 | 汇总及专项报告、两份业务 JSON、审计文件、`report-pipeline.json` |

每个 Phase 只读取表中所列资料。禁止预读全部维度、模板、检查记录、`redline-spec.md` 或完整编排说明。

## Phase 状态机

```text
-1 preflight -> -0 materialize -> 0 recon -> 1 scan -> 2 verdict -> 3 report
```

每个 Phase 核对状态。PASS 继续，WARN 记录原因后继续，FAIL 保存断点并报告缺口。仅对临时 I/O 错误或超时的幂等操作重试，最多两次，间隔 5 秒、15 秒。按需读取 `orchestration/orchestrator.md` 内的 `A-0`、`A0`、`A1`、`A2`、`A3/A4` 小节。

## Scanner 执行模式

- 支持子会话时，按注册表给出的依赖顺序分派独立会话。
- 无子会话时在当前会话逐维处理，一次只加载一维，保存结果后再处理下一维。
- 禁止递归启动 `pi` 或其他客户端，禁止向当前会话传入其他维度的提示词。
- 仅通过 `ScanContext.consume(..., compact=True)` 传递上游结果。原始记录保存在磁盘和 `ScanContext`。
- 每个维度单次传给模型的记录上限为 200 条。超限时读取 `references/scanner-output-limits.md`，记录 `truncated_count` 和证据引用，保留完整记录。
- 禁止对 `$SKILL_ROOT/scanners/registry` 目录调用 `read` 或 `cat *`；必须调用 `resolve_scanners.py --skill-root "$SKILL_ROOT" --profile "$SCAN_PROFILE" --output "$REPORT_ROOT/scanner-registry-plan.json"`。
- 模式搜索必须使用 `$SKILL_ROOT/scripts/safe_grep.py`；`--files-file` 必须取自 Scan Plan `file_lists.<class>.path` 或 `source_shards[*].file_list`，并相对 `$REPORT_ROOT` 解析，`--base-root` 必须取自 materialization 的对应 source/binary root。禁止猜测 `manifest-files.txt` 等文件名，禁止把 `--base-root` 当成清单生成器，禁止在清单缺失时静默改为递归扫描。
- 内容合规维度只能调用 `content_compliance_probe.py` 加载本地规则；禁止在 prompt、shell 参数或模型输出中拼接规则原文，禁止读取 raw evidence 正文。

## 恢复与上下文保护

详细阈值与恢复流程按需读取 `references/agent-runtime-limits.md` 和 `references/abort-recovery.md`，不得在正常激活时预读。

- 每个 Phase 边界调用 `$SKILL_ROOT/scripts/measure_context.py`，按文件大小估算上下文用量。`medium/high` 时改用摘要或分批读取。`risk=critical` 时停止向模型发送数据，保存已完成部分的断点。
- 每个 Phase 和维度完成后保存断点。仅输入内容、规则、配置、范围、工具版本和可用性、数据版本均匹配时复用。ELF 的 `--profile` 要与本次范围相同，另有配置文件时传 `--config`。
- 读取 JSON/报告前先检查字节数；优先读取紧凑摘要，必要时使用 `offset/limit` 分段。
- 完整路径只写入清单文件。扫描计划和模型上下文仅保留引用。客户端读取的摘要不超过 64 KiB。
- 每个分片最多 50 个文件。先用 `normalize_shards.py` 拆分超限分片，再用 `validate_shards.py` 校验。超过 16 片时依据 `execution_batches` 分批串行执行，不得增大单片上限。
- 调用 `references/tool-cli-contracts.json` 登记的运行期 CLI 前必须读取对应机器契约并按 argv 数组（`shell=False` 语义）执行；code 2 只归类为 `cli_contract_error`，3=warn/degraded、4=failed、5=blocked、6=critical，禁止猜参数重试。文件清单必须先经 `resolve_artifact.py` 解析。
- 工具失败时，终端只显示一行分类。命令、argv、退出码和截断后的 stderr 须脱敏后写入审计 JSON。
- `safe_grep.py` 样本须经 `summarize_grep_evidence.py` 处理，按版本读取 `samples[].match`。转换脚本须纳入版本管理，通过 `py_compile` 和测试。禁止通过 shell heredoc 临时转换结果、解析证据或补写缺失维度。无可信依据时记录阻断、降级、跳过或未验证的原因，不得默认通过。
- Phase 3 用 `report_pipeline.py` 批量调用 `build_report_values.py`、`render_template.py` 和 `audit_render.py` 的内部函数。缺少必填字段时返回 4，不得原样重试或打印 traceback。用 `scripts.report_publish.verify_publication(path)` 验证整批文件。核对 `conclusion` 和 `coverage_status` 后再报告结果。
