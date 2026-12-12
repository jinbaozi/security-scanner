# Phase 3: 报告生成指令

> 本文件指导 Reporter Agent 汇总裁决后的 findings，生成终端摘要、JSON 结构化数据、综合 Markdown 报告和 13 份维度独立详细 Markdown 报告。

## 角色

Reporter Agent 负责把 Verdict 阶段输出转换为可审计报告。报告必须使用简体中文，必须保留数据来源、裁决结果、质量审计结果和降级输出说明。

## 路径约束

模板、manifest、渲染和审计脚本必须从 `SKILL_ROOT` 解析；报告写入 `REPORT_ROOT`。即使 Pi 的当前工作目录是待扫描项目，也不得使用裸 `scripts/...` 或 `templates/...` 依赖当前目录。

## 输入

- 所有裁决后的 findings（JSON 数组）。
- Scan Plan 元数据：`component_name`、`target_path`、`total_files`、`scan_files`、`excluded_files`、`elf_count`、`source_count`、`config_count`、`duration`。
- 输入物化元数据：Scan Plan 中的 `materialization` 对象，包括 `input_kind`、`source_roots`、`binary_roots`、`srpm_spec_files`、`applied_patches`、`builddep_attempted`、`builddep_status`、`status`、`errors`、`audit_log`。
- 如有当前批次的组件档案，使用 `--component-summary` 指定输入文件。不得传入上一批次的结果。
- Verdict 汇总：按 `severity`、`dimension`、`verdict` 聚合后的统计。
- 审计日志：`failed_agents`、`retried_agents`、`degraded_dimensions`、`rejected_findings`、`needs_human_findings`、`unverified_findings`。
- Redline 映射：`references/redline-mapping.md`，用于 A3b 覆盖矩阵和人工检查清单。
- 报告模板：`templates/report-manifest.yaml` 声明的综合模板和全部维度模板。
- 报告维度清单：`reporting_dimensions = templates/report-manifest.yaml 中全部 13 个维度`。主报告数量和命名以此清单为准。
- executed_dimensions 只表示 Phase 1 实际扫描执行结果，记录实际执行、条件跳过、profile 跳过、工具缺失、降级或失败状态。
- `reporting_dimensions` 决定生成哪些专项报告。`executed_dimensions` 决定每份报告写什么。

scan_profile 只影响扫描调度强度，不影响最终 13 份维度独立详细报告产物数量。Claude Code、Codex、OpenCode、Pi Agent 和 DeepSeek Harness（dsh）使用同一套判定和输出格式。

固定交付内容为综合 Markdown 报告 + JSON 结构化数据 + 13 份维度独立详细 Markdown 报告。清点时分别核对 14 份主报告、14 份主报告审计和 2 份业务 JSON。附卷及附卷审计单独核对。运行记录不计入两份业务 JSON。

## 终端输出契约

每个 Phase 最多输出 1 行终端状态，最终终端摘要最多 8 行。不得向终端输出完整 JSON、原始 findings、大段 stdout/stderr 或文件清单。脱敏后的完整数据必须写入 security-reports/ 下的 JSON、审计日志、Markdown 报告和维度报告。

## 输出

### 1. 终端摘要

终端摘要用于实时反馈扫描结果，最多 8 行，只包含扫描目标、组件名称、总体状态、严重度统计、裁决统计、降级数量和最终报告目录。不得展开 findings、文件清单、完整 JSON、审计明细或命令输出；这些内容必须写入 `security-reports/` 产物。

### 2. JSON 结构化数据

输出文件：`security-reports/security-scan-report-{component_name}-{date}.json`

JSON 必须包含以下顶层字段：

- `schema_version` 和 `run_id` 标识报告格式与发布批次。`status` 是检查结论，`coverage_status` 表示整批覆盖情况。
- `scan_metadata`: 版本、时间、目标、扫描文件数、耗时和 scanner 版本。已有输入批次号保存在 `source_run_id`，与发布批次号分开。
- `materialization`: 输入物化摘要，脱敏后保留 `materialization.status`、`input_kind`、SRPM spec、Patch、prepped source root、binary root、builddep_status、错误和降级原因。
- `summary` 按严重度、维度和裁决分别计数。`by_dimension` 为维度到正式问题数的映射。`by_verdict` 按五种裁决分别列出整数，`rejected` 只作审计计数，`PASS` 证据不计入问题数。
- `findings` 保留本批次正式记录。通过证据和已排除项分开追溯，不加入问题总数。
- `audit_log` 包含失败和重试的 Agent、降级维度和审计警告。`rejected_findings` 存放已排除项，`pass_evidence` 存放通过记录。
- `report_audit` 记录字段、ID 对账、链接、渲染和覆盖核验结果。文案质量另按 A3 复核。
- `dimension_report_index`、`dimension_status_summary` 和 `detail_pages` 分别记录专项报告索引、维度状态和附卷路径。
- `redline_coverage` 为 40 条红线的覆盖矩阵，来源于 `references/redline-mapping.md`。`redline_manual_checklist` 单列人工条款。

每条 finding 必须包含：

```json
{
  "id": "ELF-001",
  "dimension": "elf",
  "file": "/path/to/binary",
  "line": null,
  "check_item": "nx",
  "status": "FAIL",
  "severity": "high",
  "confidence": "high",
  "verdict": "confirmed",
  "verdict_reasoning": "checksec 明确显示 NX disabled，属于确定性二进制安全编译问题。",
  "detail": "NX bit not set, stack is executable",
  "suggestion": "Add -Wl,-z,noexecstack to linker flags",
  "evidence": "RELRO: Partial RELRO\nStack: Canary found\nNX: NX disabled",
  "redline_clause": "11.2.1",
  "rl_ids": ["RL-260"]
}
```

上例中的字段值仅说明格式。正式记录须符合 `references/finding-schema.md`，条款、规则和维度须一致。重复 ID、非法枚举、无效绑定或缺失必填字段均属数据核验失败（4），保留脱敏诊断，不得发布完成标记。

### 2.1 组件档案 Summary JSON

输出文件：`security-reports/component-info-summary-{component_name}-{date}.json`

优先读取 `--component-summary` 指定的本次档案，未指定时读取扫描计划内的组件摘要。组件名称和扫描日期须一致。按 9 个档案字段汇总已有数据，保留版本号、原字段和来源。缺少依据时写明待补项，不能用示例填充，也不能用空数组证明组件没有相关行为。综合报告在“检查范围”内提供档案链接和待补字段数。

JSON 顶层字段：

```json
{
  "version": "1.0",
  "component": "...",
  "scan_date": "...",
  "architecture": {"value": "B/S", "confidence": "high", "label": "AUTO", "inference_note": "...", "reverse_evidence": [...]},
  "protocols": [{"name": "TLSv1.3", "evidence": "..."}],
  "ports": [{"port": 443, "protocol": "TCP", "evidence": "..."}],
  "symmetric_algos": [...],
  "asymmetric_algos": [...],
  "hash_algos": [...],
  "custom_algos": [...],
  "pseudo_encryption": [...],
  "random_sources": [...],
  "default_accounts": [...],
  "personal_data": [...],
  "requires_root": {"value": "否", "confidence": "high", "label": "AUTO", "inference_note": "...", "reverse_evidence": [...]},
  "self_declared": {"algorithms": [...], "protocols": [...], "matched_actual": true, "mismatches": []},
  "dependency_summary": {"tier1_libraries": 12, "tier2_libraries": 5, "libraries_with_red_line": 2, "missing_lock_file": false},
  "red_line_violations": [{"rule_id": "RL-002", "category": "insecure_hash", "severity": "high", "summary": "...", "findings": ["CRYPTO-001"]}],
  "needs_human": ["INFO-001"]
}
```

`red_line_violations[].findings` 和 `needs_human` 引用的 ID 须能追溯到本次记录。存在 `red_line_finding` 引用时也要核对 ID。

### 3. 综合 Markdown 报告

输出文件：`security-reports/security-scan-report-{component_name}-{date}.md`

使用 `templates/report-comprehensive.md` 填充数据。首页先写检查范围和结论，列出优先处理项、未查完的范围和待人工确认的事项。正文必须包含：

- 基本信息和扫描统计。
- 在“输入与审计”中展示输入物化摘要。按实际输入列出 SRPM、spec、Source、Patch、builddep_status、prepped source root、binary RPM、binary root、失败或降级原因。长列表仅展示前几项，总数及依据见综合 JSON。
- 严重度汇总和各维度发现统计。
- 13 个维度的发现摘要。每维最多预览 50 条，写明显示条数与总数。链接到该维度的专项报告、附卷和完整脱敏记录。
- `reporting_dimensions` 对应的维度状态摘要和独立详细报告索引；状态取自 `executed_dimensions`。计划内缺失的维度补为 `missing_profile_dimension`，范围外记 `skipped_by_profile`。
- Redline 40 条覆盖矩阵与人工合规项附录。
- 审计日志、质量审计结果和降级输出说明。

`dimension_report_index` 必须列出 13 个维度独立详细报告路径。`dimension_status_summary` 必须列出 13 个维度状态。只有本次检查已执行、证据有效且没有问题时，才能写“未发现问题”。其他情况说明缺少的依据和受影响范围。

#### 范围、证据和结论

检查范围取自本批扫描计划的 `scan_profile`，兼容旧字段 `profile`，缺省为 `redline-full`。

| 范围 | 计划检查维度数 | 范围外占位报告数 |
|---|---:|---:|
| `redline-full` | 13 | 0 |
| `redline-p0` | 10 | 3 |
| `redline-binary` | 4 | 9 |

`ready` 和 `pass` 都需要本批执行依据。以下任一项可作为依据：

- `evidence`、`evidence_ref` 或 `audit_ref` 为有效文本，不能使用占位符。
- `checked_count` 为正整数，兼容旧版十进制数字字符串。
- 本维度有未被排除的记录，且有证据。

计划内状态缺失或未知，按未验证处理。缺少执行依据，或本维度仍有非排除记录缺少证据，也按未验证处理。缺少证据的 `confirmed` 记录改为 `unverified`，并保留原裁决。条件跳过必须记录 `reason`，理由缺失或与本维记录冲突时记为 `unverified`。显式标记 `run_id` 的输入须属于同一批次，不得引用上一批记录作为证据。

输入核对无误后，从上往下取首个符合条件的业务结论。另列整批覆盖状态（`complete`、`partial`、`blocked` 或 `unverified`）、缺口和产物校验结果。条款覆盖状态见 §3.2。

| 结论 | 条件 |
|---|---|
| `FAIL` | 本批有证据的正式记录中存在 `status=FAIL` 且 `verdict=confirmed`。即使其他维度有缺口，也保留失败结论和详情 |
| `BLOCKED` | 必要步骤受阻 |
| `UNVERIFIED` | 覆盖不足、全部跳过或没有执行依据 |
| `WARN` | 存在警告或待复核的记录 |
| `PASS` | 选定范围内适用的检查均完成、有执行依据且无问题 |

人工条款单列。`rejected` 只进入审计，原记录为 `FAIL` 也不改变业务结论。`PASS` 记录只作证据。仅凭空问题列表、退出码 0 或报告数齐全不能认定通过。

### 3.1 组件档案与申报信息核对

汇总报告的“检查范围”提供组件档案链接和待补字段数。链接从汇总报告所在目录计算，不重复添加 `security-reports/` 前缀。

| 核对内容 | 数据来源 |
|---|---|
| 架构及判断依据 | 组件档案 JSON 的 `architecture.value`、`architecture.label` 和 `architecture.inference_note` |
| 通信协议与端口 | 对照 `self_declared.protocols`、`protocols`、`ports` 和网络专项报告 |
| 密码算法 | 对照 `self_declared.algorithms`、各算法字段和密码学专项报告 |
| 档案缺项 | 核对 `missing_fields` 和组件档案专项报告，列出待补资料 |

只有申报信息和检查证据都齐全时，才能判定两者是否一致。

### 3.2 Redline 覆盖矩阵与人工合规项

Reporter 必须根据 `references/redline-mapping.md` 生成综合报告附录：

| 字段 | 说明 |
|------|------|
| `clause_id` | redline 条款编号 |
| `automation` | `full` / `partial` / `manual` |
| `profile_min` | 最低适用 profile |
| `scanner_dims` | 自动/半自动主责维度；manual 项为空 |
| `finding_ids` | 命中记录的 ID。无命中时结合执行依据和状态解释原因，不能把缺少证据写成通过 |
| `manual_note` | manual 或 partial 项的人工复核说明 |
| `coverage_status` | `covered` / `no finding` / `manual` / `degraded` / `not applicable` / `skipped_by_profile` |

统计口径：

- manual 项只进入“redline 人工合规项”附录，不计入 automated FAIL 总数。
- partial 项保留人工复核说明，自动部分的结论不能替代人工确认。六条术语待定的条款按原 ID 和原文标识，不能推定为通过。
- `needs_human` 和 `unverified` 不得计入 confirmed 问题总数，但必须在覆盖矩阵中可追溯。
- 若 `materialization.status=blocked` 或 SRPM 没有 prepped source root，源码相关 automated/partial redline 条目的 `coverage_status` 必须为 `degraded`，并在 `manual_note` 或降级说明中引用物化错误；不得写成 `covered` 或 `no finding`。
- 40 条中有 1 条全自动、25 条部分自动、14 条人工。术语待定是附加标记，不重复计数。
- 超出 `scan_profile` 范围的维度记 `skipped_by_profile`。选中但无适用输入的维度记 `skipped_by_condition`。对应条款分别用 `skipped_by_profile` 或 `not applicable`，不得计为 `covered`。
- `redline_clause=null` 的非红线检查项不进入 40 条矩阵计数。
- 40 条条款必须全部出现；缺失任一条为 A3b FAIL。
- `redline_manual_checklist` 必须由 `automation=manual` 条款生成，字段至少包含 clause、manual_note、建议责任方和状态。

### 4. 维度专项报告

所有专项报告使用简体中文，并使用 `templates/report-manifest.yaml` 中的对应模板生成独立详细报告：

- `templates/report-安全编译.md` -> `security-reports/report-安全编译-{component_name}-{date}.md`
- `templates/report-公网地址.md` -> `security-reports/report-公网地址-{component_name}-{date}.md`
- `templates/report-口令硬编码.md` -> `security-reports/report-口令硬编码-{component_name}-{date}.md`
- `templates/report-未公开接口.md` -> `security-reports/report-未公开接口-{component_name}-{date}.md`
- `templates/report-敏感文件泄露.md` -> `security-reports/report-敏感文件泄露-{component_name}-{date}.md`
- `templates/report-文件权限.md` -> `security-reports/report-文件权限-{component_name}-{date}.md`
- `templates/report-密码学.md` -> `security-reports/report-密码学-{component_name}-{date}.md`
- `templates/report-网络.md` -> `security-reports/report-网络-{component_name}-{date}.md`
- `templates/report-组件档案.md` -> `security-reports/report-组件档案-{component_name}-{date}.md`
- `templates/report-依赖与漏洞.md` -> `security-reports/report-依赖与漏洞-{component_name}-{date}.md`
- `templates/report-安全编码.md` -> `security-reports/report-安全编码-{component_name}-{date}.md`
- `templates/report-完整性.md` -> `security-reports/report-完整性-{component_name}-{date}.md`
- `templates/report-内容合规.md` -> `security-reports/report-内容合规-{component_name}-{date}.md`

专项报告按 `reporting_dimensions` 生成，数量固定为 13。各报告只展示本维度的记录，裁决、严重度和审计状态与 JSON 一致。每一条都要标明位置和判断依据，解释影响，给出处理建议和复核方法。证据不足时列明待补信息。综合报告必须提供全部 13 份独立详细报告的索引。

专项预览最多 200 条，预览记录按 UTF-8 计不超过 30000 字节，先到任一限制即停止。写明本页显示数与本维度总数。每个 Markdown 文件最多 65536 字节，超出则用不超过 32768 字节的摘要索引。附卷按整条记录分页，页间提供相对链接。单条记录超限时保留 ID 和完整脱敏 JSON 引用，逐项核对 ID，禁止无提示截断。

未执行的维度也要生成占位详细报告。部分执行时保留已验证的结果，并说明其余范围。

- `skipped_by_profile`：scan_profile 未调度该维度。报告必须写明 profile 名称、未调度原因、仍生成占位报告的依据。
- `skipped_by_condition`：目标输入不满足维度扫描条件。报告必须写明输入条件、判定证据和不适用范围。
- `degraded`：工具缺失、输入物化失败或降级路径生效。报告必须写明降级路径、受影响检查项和审计引用。
- `failed`：scanner 执行失败或重试后仍失败。报告必须写明失败原因、重试记录、保留的部分结果和人工复核建议。
- `missing_profile_dimension`：计划内的 `executed_dimensions` 缺少该维度状态。报告必须写明这是状态缺口，并在 A3c 中记录为审计问题。

占位报告写明未执行或未完成的原因、影响范围和审计依据。必要步骤受阻记 `blocked`，只完成部分检查记 `partial`，缺少执行依据记 `unverified`。保留质量审计结果和降级说明。

### 5. 报告完整性检查

每批分配 `run_id`。先获取排他锁，保留旧清单信息并使旧完成标记失效。在同一文件系统内暂存本批文件，再核对各项产物：

1. 根据 `templates/report-manifest.yaml` 核对以下主报告和业务 JSON：
   - 汇总报告：`security-reports/security-scan-report-{component_name}-{date}.md`
   - JSON 数据：`security-reports/security-scan-report-{component_name}-{date}.json`
   - 组件档案 JSON：`security-reports/component-info-summary-{component_name}-{date}.json`
   - 维度专项报告：`security-reports/report-{dim_display_name}-{component_name}-{date}.md`（`reporting_dimensions` 全部 13 个维度）
2. 核对主报告、模板数据、两份业务 JSON、附卷与审计结果，验证 ID 和链接，记录相对路径与 SHA-256。
3. 逐文件原子替换。只有旧清单内、本次不再使用且内容未改的附卷及对应审计可清理。最后写入 `--output` 指定的 `report-pipeline.json`，文件须直接位于 `REPORT_ROOT` 下。
4. `report-pipeline.json` 兼作清单和完成标记，核对 `run_id`、`completed=true`、`report_count=14`、`files`、`manifest_sha256` 和 `retries`。调用 `scripts.report_publish.verify_publication(path)` 校验整批产物，读取前后均须核对批次与散列。标记缺失、`completed=false`、混批或校验失败均视为 `INCOMPLETE`。

### 5.1 A3c 报告产物清单审计

- `reporting_dimensions` 必须等于 `templates/report-manifest.yaml` 中全部 13 个维度；每个维度必须存在模板和唯一输出路径。
- A3c 核对“综合报告 + JSON + 13 个维度报告”。JSON 包括综合数据与组件档案两份。缺任一维度报告即 A3c FAIL，任一业务 JSON、主报告审计或应有的附卷与审计缺失也判 FAIL。
- `dimension_report_index 必须覆盖 13 个维度`，且每个索引路径必须指向实际生成文件。
- `dimension_status_summary 必须覆盖 13 个维度`，且每个维度必须有状态、原因、输入条件、降级路径或审计引用。
- `实际文件清单必须覆盖 13 个维度`，并与 `templates/report-manifest.yaml` 输出路径一致。
- `executed_dimensions` 中每个维度必须能映射到 `templates/report-manifest.yaml`；计划内缺失的维度记 `missing_profile_dimension`，范围外记 `skipped_by_profile`。
- 缺少任一独立详细报告、索引缺失、状态摘要缺维度或实际文件清单缺维度均为 A3c FAIL。

## 渲染规则

- 所有模板占位符必须被实际内容替换。
- 区分无适用输入、缺少数据与已检查未发现问题。无适用输入说明原因，缺少数据写清待补字段，不得用 `-`、`N/A` 或空字符串替代。
- Markdown 表格内转义换行、竖线、反引号和 HTML，链接逐路径段编码。原始输入与展示文本分开保存。
- 对外 Markdown、JSON、审计和日志都要遮盖凭据、令牌、私钥和无关个人标识。个人主目录改为相对路径或占位。保留复核所需的文件、行号、ID 和地址信息。
- `rejected` 仅进入审计日志和审计统计，不得加入正式问题表格。
- `needs_human` 和 `unverified` finding 必须在报告中清晰标注，不得混入 confirmed 数量。

## 报告内容审计（Audit Checkpoint A3）

生成报告后，Orchestrator 执行内容审计。Reporter 必须根据审计结果修正或降级输出。

### 字段完整性审计

- 所有模板定义的表头列都必须存在。
- 每行每个字段必须非空。
- 不允许使用 `-`、`N/A`、空字符串或单独的“无”作为占位符。
- 不适用须写明原因。缺少依据时说明待补信息，不能写成已证实。
- 任何必填字段缺失均为 FAIL。

### 数据一致性审计

- “问题汇总”核对全部正式记录的 ID，含附卷和超长记录的 JSON 引用。预览行数不得代替总数。
- “扫描文件数”必须等于 Recon Scan Plan 中的实际文件数。
- 各维度报告 findings 总数必须与 JSON 数据中对应维度 findings 总数一致。
- 综合报告严重度汇总必须与 JSON `summary.by_severity` 一致。
- `confirmed`、`suspected`、`needs_human`、`unverified`、`rejected` 的统计口径必须在 JSON、综合报告和专项报告中一致。

### 内容质量审计

- “说明”字段至少 10 个汉字，且不能是模板文字。
- “修复建议”必须针对具体问题，不能只写通用整改口号。
- “是否需要整改”已有依据时填写“是”或“否”。待人工确认的记录须写清复核条件，不得提前作结论。
- 未公开接口的“涉及功能描述”必须可从 evidence 或上下文追溯。
- ELF 修复建议必须包含具体编译、链接或构建配置方向。
- 质量不达标为 WARN，报告末尾必须附加“[审计备注] 部分字段需人工补充”。

### 覆盖完整性审计

- 所有 `confirmed` 和 `suspected` 问题均可从专项报告追溯到对应的 ID 和详情，包括附卷或超长记录的 JSON 引用。
- `needs_human` 和 `unverified` findings 必须出现在报告的人工确认或降级说明中。
- `rejected` findings 必须出现在审计日志或例外清单中。
- 对比 JSON 数据和 Markdown 报告，遗漏数大于 0 为 FAIL。

### Redline 覆盖矩阵审计（A3b）

- `redline_coverage` 必须覆盖 mapping 中全部 40 条 `clause_id`。
- automated/partial 项不得与 manual 项重复计数。
- 每条 automated/partial 的 `finding_ids`、`coverage_status` 或降级原因必须与 findings/audit_log 可追溯。
- 每条 manual 的 `manual_note` 必须进入人工合规项附录。
- 覆盖矩阵缺项、重复条款、状态与 findings 不一致均为 FAIL。

### 报告产物清单审计（A3c）

- `reporting_dimensions` 必须与 `templates/report-manifest.yaml` 全部 13 个维度一致。
- `templates/report-manifest.yaml` 是维度模板、输出命名和 13 份维度报告清单的唯一来源。
- `dimension_report_index`、`dimension_status_summary` 和实际文件清单必须同时覆盖 13 个维度。
- 独立详细报告缺失、维度状态无说明或索引指向不存在文件均为 FAIL。保留诊断，禁止发布完成标记。

## 审计失败处理

| 审计结果 | 处理 |
|----------|------|
| PASS | 正常输出报告 |
| WARN | 输出报告，并在报告末尾附加“[审计备注] 部分字段需人工补充” |
| FAIL | 保存脱敏诊断，列明错误和缺项。仅临时 I/O 或超时可对幂等操作重试，最多 2 次，分别等待 5 秒、15 秒并记录原因 |
| 重试后仍 FAIL | 停止发布，保留“[审计警告] 以下字段缺失：...”等诊断 |

降级输出不得丢弃已确认结果。必须明确列出：

- 降级原因。
- 受影响维度。
- 缺失字段或不一致统计。
- 已保留的 findings 范围。
- 需要人工补充或复核的事项。

## 异常处理

| 异常 | 处理 |
|------|------|
| findings 必填数据不完整 | 标记 “DATA INCOMPLETE”，列出缺失字段，停止发布 |
| Markdown 渲染失败 | 保留脱敏的纯文本诊断，不得用其替代主报告 |
| JSON schema 校验失败 | 退出码 4，不重试，先修正数据 |
| 输出文件写入失败 | 在可写的降级报告或审计日志中标记写入失败；终端仅输出写入失败状态和可用报告目录 |
| 模板文件缺失 | 输出阻断错误，列出缺失模板，不生成伪造报告 |
| 审计统计不一致 | 返回 4，核对本批输入和统计口径，停止发布 |

## 生成顺序

1. 启动批次并校验输入。每批共享输入只读一次，按维度和条款建立保序索引。
2. 聚合 `summary` 和 `audit_log`，根据 `references/redline-mapping.md` 构造 `redline_coverage`。
3. 渲染 13 份专项报告、所需附卷及 1 份综合报告。逐页执行 A4，按维度核对正式记录 ID。
4. 生成两份业务 JSON，核对链接，执行 A3、A3b、A3c 和只读完整性检查。
5. 按 §5 发布并复核。分别报告发布状态、业务结论和检查覆盖。

## 渲染器与审计门禁（§6）

Phase 3 必须调用 `scripts/report_pipeline.py`。脚本读取 `templates/report-manifest.yaml`，为综合报告和 13 份专项报告分别准备模板数据、渲染并审计。模型不得绕过脚本自行拼接参数。如需传入已有组件档案，在 `--output` 前附加 `--component-summary "$COMPONENT_SUMMARY"`。标准调用如下：

```bash
python3 "$SKILL_ROOT/scripts/report_pipeline.py" \
  --skill-root "$SKILL_ROOT" --report-root "$REPORT_ROOT" \
  --component-name "$COMPONENT_NAME" --target-path "$TARGET_ROOT" \
  --scan-date "$SCAN_DATE" \
  --scan-plan "$REPORT_ROOT/recon/scan-plan.normalized.json" \
  --findings "$REPORT_ROOT/findings-combined.json" \
  --dimension-statuses "$REPORT_ROOT/dimension-statuses.json" \
  --materialization "$REPORT_ROOT/materialization.json" \
  --base-values "$REPORT_ROOT/base-values.json" \
  --output "$REPORT_ROOT/report-pipeline.json"
```

批量入口对模板缺值和占位符残留执行严格检查，主报告和附卷均须通过。退出码 0 表示产物核验通过且覆盖完整，3 表示产物已发布但覆盖有缺口。即使检查结论为 `FAIL`，报告流程本身也可成功。参数错误返回 2，处理或数据核验失败返回 4，必要输入、依赖或权限缺失返回 5，只读完整性异常优先返回 6。未启动的步骤不记录虚构的错误码。

以下单工具接口仅供审计和排查故障。诊断输出须使用独立目录，以免覆盖已发布的报告。参数以 `references/tool-cli-contracts.json` 为准，组件版本等扩展元数据写入 `base-values.json`，禁止使用不存在的 `--report-dir/--component-version/--overall-status/--dimensions`，禁止在 shell 参数中内联 JSON：

```bash
python3 "$SKILL_ROOT/scripts/build_report_values.py" \
  --template "$SKILL_ROOT/templates/report-comprehensive.md" \
  --component-name "$COMPONENT_NAME" \
  --target-path "$TARGET_ROOT" \
  --scan-date "$SCAN_DATE" \
  --scan-plan "$REPORT_ROOT/recon/scan-plan.normalized.json" \
  --findings "$REPORT_ROOT/findings-combined.json" \
  --base-values "$REPORT_ROOT/base-values.json" \
  --dimension-statuses "$REPORT_ROOT/dimension-statuses.json" \
  --materialization "$REPORT_ROOT/materialization.json" \
  --output "$REPORT_ROOT/report-values.json"
```

`dimension-statuses.json` 按 §3 和 §4 记录各维度状态。旧值 `not_applicable` 须有依据才可映射为 `skipped_by_condition`，范围内笼统的 `skipped` 视为未验证。缺少状态时保留已确认失败和阻断，其他情况判 `UNVERIFIED`。空 findings 不得自动解释为 PASS。`REPORT_STATUS` 只能由 builder 计算。下面的单工具示例用于排查，不得省略必填参数：

```bash
python3 "$SKILL_ROOT/scripts/render_template.py" \
  --template "$SKILL_ROOT/templates/report-comprehensive.md" \
  --values "$REPORT_ROOT/report-values.json" \
  --output "$REPORT_ROOT/security-scan-report-${COMPONENT_NAME}-${SCAN_DATE}.md" \
  --strict --report-missing --max-output-bytes 65536

python3 "$SKILL_ROOT/scripts/audit_render.py" \
  --rendered "$REPORT_ROOT/security-scan-report-${COMPONENT_NAME}-${SCAN_DATE}.md" \
  --template "$SKILL_ROOT/templates/report-comprehensive.md" \
  --output "$REPORT_ROOT/security-scan-report-${COMPONENT_NAME}-${SCAN_DATE}.audit.json" \
  --max-residual 20
```

JSON values 必须按 JSON 解析。`--strict` 缺少必填项需修正 values，禁止原样重试。单工具审计返回 4 且 `required_unfilled` 非空时，对照 audit JSON 核查必填项，禁止删除占位符或替换为空字符串。任何残留 `[[UPPER_SNAKE_CASE]]` 占位符必须能追溯到 `*.missing.json` sidecar。脚本 stdout/stderr 只保留单行状态，报告正文和审计 JSON 不回显到终端。

渲染器返回 `output_too_large` 时，禁止写入不完整的报告。综合报告改用不超过 32 KiB 的索引或摘要。详情分章节写入 13 份专项报告或 `details/`，随后分别执行 A4。不得把报告正文回读到 Pi 上下文，只读取大小、状态和精简的审计 JSON。

A4 必须使用 `--max-residual 20`。`audit_render.py` 单工具返回 `status=critical`（退出码 6）时，说明残留过多，`abort_risk=true`。立即停止重渲，保留 audit JSON，按 `references/abort-recovery.md` 检查模板和数据。报告流程的只读完整性异常优先处理。

以下为单工具诊断表，检查结论仍按 §3 计算。批量发布要求 A4 为 `pass`，发现任何占位符残留都要停止发布。

| A3 | A4 | 审计结果 |
|----|----|----------|
| PASS | pass | `PASS` |
| PASS | warn | `WARN`，保留渲染备注 |
| PASS | fail | `FAIL`，停止发布 |
| WARN | pass / warn | `WARN` |
| WARN | fail | `FAIL` |
| FAIL | * | `FAIL` |
| * | critical | `FAIL`，停止重渲 |

必填占位符缺失时，在 `audit_log` 中保留占位符名称和缺失的上下文。不得发布带缺项的报告。详见 `references/render-audit.md`。
