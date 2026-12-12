# 渲染审计（A4 Audit Checkpoint）

> 在 Phase 3 报告生成之后、视为最终输出之前执行。本文件定义 A4 审计点、必填/可选占位符契约以及降级路径。

## 角色

Orchestrator 通过 `scripts/report_pipeline.py` 调用 `scripts/audit_render.py` 的审计逻辑，检查渲染后残留的占位符。最常见的原因是模板和渲染器命名不一致，例如 `{}` 与 f-string 冲突。A4 检查渲染完整性，finding 内容由 A3 核对。

## 模板契约

每个 `templates/*.md` 必须在文件首部声明 YAML frontmatter 形式的 contract：

```markdown
---
required:
  - COMPONENT_NAME
  - SCAN_DATE
  - TOTAL_FILES
optional:
  - DURATION_SECONDS
  - AUDIT_NOTES
---

# Report for [[COMPONENT_NAME]]
Date: [[SCAN_DATE]]
Total: [[TOTAL_FILES]]
Duration: [[DURATION_SECONDS]] sec
Notes: [[AUDIT_NOTES]]
```

占位符语法为 `[[UPPER_SNAKE_CASE]]`，**禁止使用**：

- `{name}` —— 与 f-string 冲突，f-string 会主动求值，未定义变量触发 `NameError`。
- `${name}` —— `string.Template` 默认语法，可能与文档中的 `$PATH` 等环境变量示例混淆。
- `<NAME>` —— 与 HTML/XML 标签冲突。

## 审计流程

### Step 1: 构建 values 并调用 `scripts/render_template.py`

先使用 `scripts/build_report_values.py` 从 Scan Plan、聚合 findings 和基础元数据生成完整 JSON values。builder 必须接收 `--template/--component-name/--target-path/--scan-date/--output`，复杂输入只通过 `--scan-plan/--findings/--base-values/--dimension-statuses/--materialization` JSON 文件传递；禁止使用 `--report-dir/--overall-status/--dimensions` 或内联 JSON。`REPORT_STATUS` 由 builder 根据 findings 与维度覆盖计算，不接受调用者强制指定。`render_template.py` 对 `.json` 或内容以 `{` 开头的 values 使用 JSON 对象解析；解析失败返回 `reason=invalid_values`。strict 缺失时只允许重建 values，不得原样重试。

`SKILL_ROOT` 是 `SKILL.md` 解析符号链接后的真实父目录。Phase 3 必须调用 `scripts/report_pipeline.py`，每批读取一次共享输入。下列命令仅供单模板排查，输出须放入独立诊断目录，不能覆盖已发布的批次：

```bash
python3 "$SKILL_ROOT/scripts/render_template.py" \
    --template "$SKILL_ROOT/templates/report-comprehensive.md" \
    --values "$REPORT_ROOT/report-values.json" \
    --output "$REPORT_ROOT/security-scan-report-${COMP}-${DATE}.md" \
    --strict \
    --max-output-bytes 65536
```

返回值与 `strict` 模式：

| 模式 | 行为 |
|------|------|
| 默认（safe） | 缺占位符保留为 `[[NAME]]`，渲染继续，缺失列表写入 `*.missing.json` sidecar |
| `--strict` | 必填占位符缺失时退出码 4，渲染拒绝；可选缺失仍保留字面量 |

### Step 2: 调用 `scripts/audit_render.py`

```bash
python3 "$SKILL_ROOT/scripts/audit_render.py" \
    --rendered "$REPORT_ROOT/security-scan-report-${COMP}-${DATE}.md" \
    --template "$SKILL_ROOT/templates/report-comprehensive.md" \
    --output "$REPORT_ROOT/security-scan-report-${COMP}-${DATE}.audit.json" \
    --max-residual 20
```

指定 `--output` 时审计详情原子写入 JSON，同时终端始终输出一行 `render-audit status=...` 摘要；不能以“终端无输出”判断成功或失败。返回 JSON 中 `status` 字段：

| Status | 触发条件 | 退出码 | 后续处理 |
|--------|----------|--------|----------|
| `pass` | 无任何残留占位符 | 0 | 继续核对报告清单和内容 |
| `warn` | 仅 optional 或 unknown 残留 | 3 | 保留渲染备注，按 Step 3 核对发布条件 |
| `fail` | 任意 required 残留 | 4 | 停止发布，修正数据或模板。禁止原样重试 |
| `critical` | 残留出现次数（含同名重复）超过 `--max-residual 20` | 6 | 设置 `abort_risk=true`，停止重渲并按恢复 SOP 处理 |

`critical` 的退出码 6 优先于 required/optional 分类，避免大面积渲染失败继续消耗上下文。`--max-residual` 的策略上限固定为 20，传入更大值属于策略弱化并以 blocked/code 5 拒绝。

### Step 3: 综合判定

以下是单工具审计结果。`scripts/report_pipeline.py` 批量发布要求每页 A4 为 `pass`，任何占位符残留均按数据核验失败处理（4）。批量入口的退出码 6 表示只读完整性异常，优先处理。扫描的业务结论按 `orchestration/reporter.md` 判定。

| A3 | A4 | 审计结果 |
|----|----|----------|
| PASS | pass | `PASS` |
| PASS | warn | `WARN`，保留渲染备注 |
| PASS | fail | `FAIL`，停止发布 |
| WARN | pass / warn | `WARN` |
| WARN | fail | `FAIL` |
| FAIL | * | `FAIL` |
| * | critical | `FAIL + 停止重渲，进入恢复 SOP` |

## 异常处理

| 异常 | 处理 |
|------|------|
| 模板无 frontmatter contract | 视为"无必填约束"；所有残留 placeholder 触发 warn |
| `render_template.py` 自身报错（语法错误、模板不存在） | 退出码非 0，报告生成中断，进入降级路径 |
| `output_too_large` | 禁止写入部分文件。改用不超过 32768 字节的摘要索引，按整条记录分页。每页按 UTF-8 计最多 65536 字节，主报告和各附卷分别审计 |
| 必填占位符缺失 | 记录 `audit_log`，输出“渲染未完成”诊断。仅临时 I/O 或超时允许对幂等操作重试，最多 2 次，依次等待 5 秒、15 秒 |
| Sidecar `.missing.json` 文件保留 | 作为审计追溯依据，30 天后可清理 |

## 与 f-string 的兼容性边界

`scripts/render_template.py` 必须保持 f-string 安全：

- 不允许在 `render_template.py` 内部用 f-string 渲染用户模板——会重新引入同一问题。
- 不允许把 `values` 字典通过 `format(**values)` 传给模板——`{` 在模板里仍是有效字符。
- 使用 `string.Template.safe_substitute` 进行替换。`--strict` 在替换前校验必填项，保留缺失的可选项供审计。

## 占位符命名规范

| 前缀 | 用途 | 示例 |
|------|------|------|
| `META_*` | 元数据 | `META_COMPONENT`, `META_DATE` |
| `STAT_*` | 统计计数 | `STAT_TOTAL_FILES`, `STAT_CRITICAL_COUNT` |
| `SECTION_*` | 维度章节正文 | `SECTION_ELF_FINDINGS`, `SECTION_URL_FINDINGS` |
| `TABLE_*` | 表格内容 | `TABLE_REDLINE_COVERAGE` |
| `AUX_*` | 辅助段落 | `AUX_AUDIT_NOTES`, `AUX_DEGRADATION_NOTE` |

任何不在白名单的占位符仍可被解析，但审计脚本会标记为 `unknown_unfilled` 供人工复核。

## 参考示例

### 模板迁移（从 `{var}` 到 `[[VAR]]`）

如需实现占位符迁移工具，先把脚本加入 `scripts/`，纳入版本管理、登记机器契约并通过测试。辅助脚本不存在或未登记，运行时不得调用。迁移规则：

1. 必须是 `[a-z_][a-z0-9_]*` 命名（与小写一致）。
2. 不在 `{ }` 内嵌套其他 `{` 或 `}`。
3. 不在代码块（``` ```）或行内代码（`` ` ``）内。
4. 转大写：`{elf_findings}` → `[[ELF_FINDINGS]]`。

人工 review 迁移后的模板，确认无遗漏或误转。