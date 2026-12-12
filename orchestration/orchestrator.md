# Orchestrator 编排指令

> 本文件定义 Orchestrator 的 Phase 调度逻辑、审计检查点和错误处理策略。

## 渐进式披露加载白名单（不可协商）

| 阶段 | 允许加载 | 禁止加载 |
|------|----------|----------|
| 激活 | `SKILL.md`、`orchestration/router.md` | 本文件全文、任意 `scanners/*`、`templates/*`、`redline-spec.md`、`README.md` |
| Phase -1 | `references/dependency-check.md` | recon/scanners/templates/verdict |
| Phase -0 | `scripts/package_materializer.py` 及其帮助/输出 | scanner prompts |
| Phase 0 | `orchestration/reconnaissance.md` | verdict/reporter/templates |
| Phase 1 | registry API、入选维 `meta.yaml` | 未入选维 scanner、templates |
| Phase 1.5 | 当前维 `scanner.md` + `meta.references` + `references/finding-schema.md` + 分片文件列表 + compact consumes | 其他维 scanner、全量 findings、`redline-spec.md`、`redline-mapping.md` |
| Phase 2 | `references/verdict-rules.md` + `references/finding-schema.md` + findings | templates 全文、未选中维 references |
| Phase 3 | `orchestration/reporter.md` + manifest/templates + `redline-mapping.md`/`redline-spec.md` | 重新加载全部 scanner prompts |

不得向用户回显已读文件全文、完整文件清单或原始 JSON；审计细节只写入 `security-reports/`。

## 路径解析与宿主能力检测

- `SKILL_ROOT` = 已加载 `SKILL.md` 解析符号链接后的真实父目录绝对路径。所有 `scripts/`、`scanners/`、`templates/`、`references/` 路径均从此目录解析。
- `TARGET_ROOT` = 用户输入目标的绝对路径；不得通过切换到 skill 目录改变扫描目标语义。`REPORT_ROOT` 默认是目录目标下的 `security-reports/`，包文件目标则位于其父目录下。报告目录必须独立于只读规则目录，枚举目标时排除本次和历史报告。
- Claude Code、Codex、OpenCode、Pi Agent、DeepSeek Harness（dsh）共用同一流程。先确认宿主能执行命令、读取规则和目标、写入独立报告目录。缺少必要能力时停止并说明 `BLOCKED`，能写文件则保存诊断，无法启动脚本时由宿主报告原因，不编造退出码。
- Phase -1 首先执行 `python3 "$SKILL_ROOT/scripts/pi_preflight.py" --target "$TARGET_ROOT" --agent "$AGENT" --capabilities "$CAPABILITIES" --output-json "$REPORT_ROOT/pi-preflight.json"`。`AGENT` 取 `pi`、`opencode`、`dsh`、`codex` 或 `claude-code`。`CAPABILITIES` 按宿主实际授权填写，以逗号分隔。必需能力为 `command,read_target,read_skill,write_report`，支持子会话再加 `subagent`。旧 Pi 入口兼容不带这两个参数的调用。
- 各阶段边界及发布前检查规则目录的只读基线，完整性异常立即停止。
- 宿主支持子会话就按维度分派。无子会话时在当前会话串行执行，每次只加载一个维度，完成后把结果写入 `security-reports/findings/`。禁止递归启动 `pi`。

## 整体流程

```text
Phase -1: Pre-flight Check -> 审计 -> Phase -0: 输入物化 -> 审计 A-0
-> Phase 0: Recon -> 审计 A0
    -> Phase 1: Registry Scheduling -> Phase 1.5: Scanner Sessions -> 审计 A1/A1b/A1c -> Phase 2: Verdict -> 审计 A2
-> Phase 3: Report -> 审计 A3 -> 输出
```

## 输入参数

Orchestrator 必须接收以下输入：

| 参数 | 必填 | 默认值 | 说明 |
|------|------|--------|------|
| `target_path` | 是 | 无 | 待扫描目标路径；可以是普通源码目录、`.src.rpm`、binary `.rpm` 或包含 RPM/SRPM 的目录 |
| `scan_profile` | 否 | `redline-full` | 扫描 profile，决定 Phase 1 可调度维度 |

合法 `scan_profile` 仅包括：

- `redline-p0`：`elf`、`url`、`secret`、`comment`、`fileleak`、`permission`、`crypto`、`network`、`component-info`、`dependency`
- `redline-full`：全部已定义 13 维（`elf`、`url`、`secret`、`comment`、`fileleak`、`permission`、`crypto`、`network`、`component-info`、`dependency`、`secure-coding`、`integrity`、`content-compliance`）
- `redline-binary`：`elf`、`fileleak`、`permission`、`dependency`

未提供 `scan_profile` 时默认使用 `redline-full`。任何不在合法列表中的 `scan_profile` 都必须立即 `FAIL`，按参数错误处理（退出码 2），停止后续 Phase，不重试。

## 终端摘要格式

默认采用最小终端输出：每个 Phase 最多输出 1 行终端状态，最终终端摘要最多 8 行。不得向终端输出完整 JSON、原始 findings、大段 stdout/stderr 或文件清单；完整数据必须写入 security-reports/ 下的 JSON、审计日志、Markdown 报告和维度报告。Phase 3 完成后只输出报告目录、关键状态和降级计数，详细摘要以报告产物为准。

## 外部工具状态模型

所有 scanner 和 Orchestrator 内置工具调用必须先分类，再决定是否继续、重试或降级：

| 状态 | 含义 | 降级规则 |
|------|------|----------|
| `available` | 工具可执行，指定解析器能读取输出 | 正常使用，不得记为 degraded |
| `missing` | 命令不存在或执行返回 command not found | 可形成 `confirmed_unavailable` |
| `broken` | 工具存在但解释器、共享库、权限或运行依赖缺失 | 可形成 `confirmed_unavailable` |
| `invocation_error` | 参数错误、usage error、调用方式不兼容 | blocked/unverified，不得降级 |
| `parse_error` | 命令成功但输出无法解析，且同工具备用 parser 也失败 | blocked/unverified，不得降级 |
| `confirmed_unavailable` | `missing` 或 `broken` 具备可审计证明 | 可按合约进入降级路径 |
| `user_approved_degraded` | 用户明确接受降级，且记录 `user_approval_ref` | 可按用户授权降级 |

`invocation_error/parse_error 不得静默降级`。任何 `degraded_dimensions`、scanner 降级 finding 或 Phase 降级必须保留 `unavailable_proof`（command、exit_code、stderr_summary、audit_log_ref）或 `user_approval_ref`。

### 顺序执行

Phase -1、Phase -0 和 Phase 0 必须顺序执行，前一 Phase 完成后才能进入下一 Phase。

### Phase -0：输入物化（Package Materialization）

Phase -1 完成后、Recon 之前必须执行输入物化。Orchestrator 按以下条件调用 `python3 "$SKILL_ROOT/scripts/package_materializer.py" --target "$TARGET_ROOT" --report-dir "$REPORT_ROOT" --output-json "$REPORT_ROOT/materialization.json"`，生成稳定命名的 materialization JSON 文件。以上命令只列基础参数，SRPM 还需满足下述授权与隔离要求。Phase 0 只读取该 JSON 中的 `source_roots`、`binary_roots` 和 `materialization` 状态，不得直接把 SRPM 外层解包目录当成源码树。终端只保留一行物化状态摘要。

物化子进程必须设超时，`rpm2cpio=120s`、`cpio=300s`、`rpmbuild=1800s`。旧版 `dnf=600s` 只供宿主单独准备环境时参考，扫描进程不运行 `dnf`。超时返回可审计退出码，不得抛出 traceback。物化的 `command_log` 记录 `exit_code`、`timed_out`、`duration_seconds` 和截断脱敏后的 `stderr_summary`。宿主命令超时须高于当前子进程上限。

输入处理规则：

- `.src.rpm` / `.srpm`：用 `rpm2cpio` + `cpio` 解出 `.spec`、`Source*`、`Patch*`。`%prep` 会执行包内脚本。只有用户明确授权（`--allow-prep`），且宿主确认输入只读、网络断开、进程在非特权环境中隔离运行（`--isolated-prep`），才可在独立 `_topdir` 执行 `rpmbuild -bp --nodeps` 生成应用补丁后的源码。参数只记录授权和宿主声明，不能建立隔离。缺一项或以 root 运行时阻断该步（5）。
- binary `.rpm`：展开到 `materialized/binary-root/`，ELF、权限、敏感文件、依赖线索从该 binary root 进入扫描。
- 包含 RPM/SRPM 的目录：递归识别所有 `*.rpm`，分别按 SRPM 和 binary RPM 处理。
- 普通目录：标记为 `source_tree` / `raw_directory`，不执行 SRPM 物化，但最终报告必须说明未验证 RPM patch 语义。

`%prep` 失败时保留原因。疑似构建依赖缺失时，`dnf builddep <spec>` 需另行授权，由宿主在扫描进程外准备依赖。涉及 root/sudo 授权的操作由宿主处理，禁止向 Agent 提供密码。兼容参数 `--allow-builddep` 不会在扫描进程中安装软件，也不能替代 `%prep` 授权。环境变更后重新校验输入和隔离条件。

materialization JSON 必须包含：

```json
{
  "input_kind": "srpm|binary_rpm|package_directory|source_tree|unknown",
  "source_roots": [{"path": "/abs/materialized/rpmbuild/pkg/BUILD/pkg-1", "origin": "source_prepped"}],
  "binary_roots": [{"path": "/abs/materialized/binary-root/pkg.x86_64", "origin": "binary_rpm"}],
  "srpm_spec_files": ["/abs/materialized/rpmbuild/pkg/SPECS/pkg.spec"],
  "applied_patches": ["fix.patch"],
  "builddep_attempted": false,
  "builddep_status": "not_required|authorization_required|root_authorization_required|succeeded|failed|prep_failed_after_builddep",
  "status": "ready|blocked",
  "errors": [],
  "audit_log": [],
  "command_log": [{"command": "rpmbuild", "exit_code": 0, "timed_out": false, "duration_seconds": 287.5, "stderr_summary": ""}]
}
```

Phase 0 的 `target` 必须改为物化后的源码根和二进制根集合。`source_shards` 只能来自 `origin=source_prepped` 或 `origin=raw_directory` 的源码文件。SRPM 外层 `Source*.tar.*`、`Patch*` 和 `.spec` 只能作为物化证据，不得计入已扫描源码。

普通目录须满足 `input_kind=source_tree` 和 `status=ready`，唯一的源码根与目标一致（`origin=raw_directory`）。运行 `python3 "$SKILL_ROOT/scripts/directory_inventory.py" --target "$TARGET_ROOT" --report-root "$REPORT_ROOT" --materialization "$REPORT_ROOT/materialization.json" --profile "$SCAN_PROFILE"`，共享文件清单和权限数据。RPM/SRPM 按物化结果处理，不用这个入口。

Recon 完成后必须依次调用 `$SKILL_ROOT/scripts/normalize_shards.py`、`$SKILL_ROOT/scripts/validate_shards.py` 和 `$SKILL_ROOT/scripts/summarize_scan_plan.py`；摘要器的 `--input` 固定为 Recon 生成的 `$REPORT_ROOT/recon/scan-plan.normalized.json`，不得传入 Phase -0 的 materialization JSON，也不得使用不存在的 `--materialization` 参数。单片超过 50 由 normalizer 确定性拆分，总片数超过 16 按 validation 的 `execution_batches` 串行调度；Pi 只读取紧凑的 `scan-plan.summary.json` 与 shard validation，不读取完整路径列表。

进入下一步前，确认上一步的状态允许继续。按上游 JSON 的 artifact/file-list 引用定位文件，核对可读性、JSON 格式和字段约束。缺失产物时停止当前 Phase 并记录 `expected_artifact`、`producer_phase`、`producer_status` 和 `reason`，禁止通过猜文件名重试。`references/tool-cli-contracts.json` 已登记全部运行期 CLI，参数从该文件取得并以 argv 数组执行，不得由自然语言猜测。所有 Scan Plan 清单先经 `resolve_artifact.py` 解析，禁止进程替换和固定文件名。Phase 1 的 `safe_grep.py --files-file` 必须来自 `file_lists.<class>.path` 或 `source_shards[*].file_list`，禁止猜测 `manifest-files.txt`，禁止在清单缺失时静默递归整个物化目录。

退出码描述执行情况。0 表示步骤成功，2 表示参数错误（`cli_contract_error`），3 表示警告或降级，4 表示处理或数据核验失败，5 表示权限、依赖或输入不足。6 表示严重异常，优先处理只读完整性异常。各工具自己的上下文或渲染风险码按其文档解释。未执行的步骤不记退出码。扫描结论见 Phase 3。

### Phase 1：注册表加载与拓扑调度

Phase 1 通过目录发现调度，不枚举固定 scanner 路径。禁止对 `$SKILL_ROOT/scanners/registry/` 目录执行 `read` 或 `cat *`。先校验 `scan_profile`，再调用 `$SKILL_ROOT/scripts/resolve_scanners.py --skill-root "$SKILL_ROOT" --profile "$SCAN_PROFILE" --output "$REPORT_ROOT/scanner-registry-plan.json"`。

1. 注册表通过 `discover_scanners(Path(SKILL_ROOT) / "scanners")` 读取元数据和提示词。按 `selected_scanners = discovered_scanners ∩ profile_dimensions` 确定检查范围。
2. `selected_with_dependency_closure(discovered_scanners, selected_scanners)` 补齐 `meta.consumes` 的依赖。通过 `topological_order(...)` 检查循环依赖，按依赖顺序调度，不扩大 profile 的检查范围。
3. 初始化 `ScanContext()`，本次扫描各维度仅通过它交换 findings。上游因 profile、输入条件或工具限制未执行时，下游记录依赖维度、原因和替代方案。仍能执行的主维度检查继续执行。

调度状态必须区分：

- `scheduled_dimensions`：被 registry 发现且被 profile 选中的维度。
- `skipped_by_profile`：被 registry 发现但不在当前 profile 中的维度，不计入失败。
- `missing_profile_dimensions`：profile 声明但 registry 未发现的维度，记录为本次 profile 覆盖缺口；若该缺口影响 profile 的必检目标，Phase 1 审计应给出 `WARN` 或 `FAIL`。
- `skipped_by_condition`：profile 选中且 registry 可发现，但因输入类型不适用而跳过的维度，记录具体条件和依据，不因跳过而创建问题。

### Phase 1.5：启动维度检查

按 `selected_scanners` 的依赖顺序分派子会话。宿主不支持子会话时，在当前会话依次处理，每次只加载一个维度。

1. 读取该维度的 `meta.yaml`、`scanner.md` 和 `references/finding-schema.md`。按 `meta.references` 加载获准的资料，标为 `scope=tool` 的文件只供本地脚本读取。
2. 对每个 `meta.consumes` 条目，调用 `context.consume(dim, severity_filter, token_budget, compact=True)`。将上游摘要作为用户消息里的 JSON 数据传入，禁止写入系统提示词。
3. 解析检查记录，调用 `context.publish(scanner_id, findings)` 发布本维度结果并保存断点。`ScanContext` 保留原始记录，供 Phase 2 裁决和 Phase 3 报告使用。

ELF 检查使用 `--batch-size 20 --checkpoint --resume` 并传入 `--profile "$SCAN_PROFILE"`。使用外部配置时同时传入 `--config` 和文件路径。每个 batch 原子保存，按 `references/abort-recovery.md` 校验断点指纹，仅复用匹配的有效结果。

### Phase 2：裁决输入

调用 `context.all_findings()` 收集已发布的记录。按 `references/verdict-rules.md` 跨维度去重，补充 `confidence` 和 `verdict_reasoning` 后执行 A2 审计。

### 条件跳过

| 条件 | 影响维度 | 行为 |
|------|----------|------|
| 维度不在当前 `scan_profile` 中 | 任意维度 | 记录 `skipped_by_profile`，不启动 scanner，不计入失败。 |
| 维度在 profile 中但 registry 未发现 | 任意维度 | 记录 `missing_profile_dimensions`；A1/A1b 按 profile 必检目标判定 WARN 或 FAIL。 |
| `elf_files` 为空 | `elf` | 记录 `skipped_by_condition`，不启动 ELF Scanner。 |
| `source_shards` 为空 | `url`, `secret`, `comment`, `crypto`, `network`, `component-info`, `secure-coding`, `content-compliance` | 跳过源码侧能力；若因 SRPM `%prep` 未完成导致无 prepped source root，覆盖状态必须为 degraded/blocked，不得写成 covered/no finding。若维度还有 config/manifest 输入，可仅降级相关检查项。 |
| `config_files` 为空 | `secret`, `url`, `crypto`, `network`, `component-info`, `dependency`, `integrity`, `content-compliance` | 跳过配置/声明扫描能力，记录降级原因。 |
| `docker_files` 为空 | `component-info` | root 启动信号降级为单源 INFERRED。 |
| `dependency_files` 为空 | `dependency` 主责，`crypto`, `network` 受影响 | Dependency Scanner 产出 `MISSING_LOCK_FILE` WARN finding。Crypto/Network 不重复产出该 finding，仅跳过依赖版本增强能力。 |
| 无 C/C++ 源码 | `secure-coding` | 记录条件跳过；若存在其他源码语言，可仅执行通用注释/脚本 pattern。 |
| 非 RPM/DEB 且无构建/安装脚本 | `integrity` | 记录 `needs_human` / `unverified` 降级项，不得直接判为 FAIL。 |
| 无 UI、资源、文档文件 | `content-compliance` | 记录条件跳过；报告覆盖矩阵标为“无适用输入”。 |
| 对应依赖不可用且无降级方案（或用户已拒绝降级） | 任意维度 | 跳过该维度，记录 `degraded_dimensions`。 |

## Phase 边界 Context 自检

Phase 0、1、2、3 切换前必须调用 `$SKILL_ROOT/scripts/measure_context.py`，只读取 artifact 文件大小元数据，不读取正文：

```bash
python3 "$SKILL_ROOT/scripts/measure_context.py" \
  --phase phase-1 --inputs "$REPORT_ROOT/recon/scan-plan.summary.json" \
  --output "$REPORT_ROOT/audit/context-phase-1.json"
```

`risk=low` 时继续执行。`medium/high` 时改用 compact 摘要，分批数据写入文件。`risk=critical` 时禁止继续向模型注入数据，先写 partial checkpoint，再停止当前 Phase。终端只保留一行风险状态。

## 审计检查点

### 三级处理

```text
PASS -> 进入下一 Phase
WARN -> 记录警告，继续执行，并在最终报告中标注
FAIL -> 进入修复循环（最多 2 次自动修复）-> 仍失败则降级
```

仅临时 I/O 错误或超时允许对幂等操作自动重试。下文所有重试均受此限制。校验失败保留诊断，禁止原样重试或把不完整结果标记为完成。

### A-0（输入物化审计）

- `target_path` 为 `.src.rpm` 时，必须证明已完成 `rpmbuild -bp --nodeps`，且至少产生一个 `origin=source_prepped` 的 `source_roots`：PASS。
- `target_path` 为 binary `.rpm` 时，必须证明已展开到 `binary_roots`，且该 root 进入 Phase 0 文件枚举：PASS。
- 同时存在 SRPM + binary RPM 时，源码证据与二进制证据必须分别保留 `origin`，不得混合来源：PASS。
- 普通目录输入标记为 `raw_directory`：WARN，报告说明未验证 RPM patch 语义。
- SRPM 物化失败、未授权 builddep、builddep 后仍无法 `%prep`：FAIL，继续输出外层包完整性/错误报告，但 `overall_redline_assurance=blocked`；源码相关 redline 覆盖项标为 `degraded` 或 blocked，不得输出“完整通过”。
- A-0 必须检查 `materialization.audit_log`、`errors`、`builddep_attempted`、`builddep_status` 是否进入最终报告。

### A0（Recon 审计）

- 覆盖率 >= 90%：PASS。
- 80% ≤ 覆盖率 < 90%：WARN。
- 覆盖率 < 80%：FAIL。
- 分片超限：FAIL。

### A0b（Redline Profile 输入审计）

- `scan_profile` 非法：FAIL，列出合法值并停止进入 Phase 1。
- profile 所需输入已识别：PASS。
- 缺少可选输入（如 `communication_matrix_path`）：WARN，记录降级路径并继续。
- 缺少必需输入且无降级路径：FAIL。

### A1（Scan 审计）

- 所有入选 Scanner 完成且输出符合 schema：PASS。
- `missing_profile_dimensions` 为空或仅影响非必检能力：PASS/WARN，需在最终报告标注。
- `missing_profile_dimensions` 影响当前 profile 必检目标：FAIL。
- 1 个 Scanner 失败：WARN，仅对可重试的失败项重试（最多 2 次）。
- 2–3 个 Scanner 失败且未超过 30% 阈值：部分降级，继续其他维度。
- 失败维度数超过当前 profile 可调度维度数的 30%：优先判 FAIL，Phase 级降级，收集已完成结果。

### A1b（Redline 维度执行/Skip 审计）

- 逐项核对 13 个维度的调度和覆盖。当前 profile 范围外记 `skipped_by_profile`。范围内记录 `scheduled_dimensions` 或 `missing_profile_dimensions`，再核对各项执行依据、`skipped_by_condition` 或 `degraded_dimensions` 的原因。全部有据可查才通过本项审计，调度成功不代表检查通过。
- 任一 profile 维度没有执行结果且没有 skip/degraded 原因：WARN；若影响必检目标则 FAIL。
- `degraded_dimensions` 必须包含 `dimension`、`reason`、`fallback`、`audit_log_ref`，并且必须包含 `unavailable_proof` 或 `user_approval_ref`；缺少 `confirmed_unavailable` proof 或 `user_approved_degraded` 审计引用时不得标记 degraded。

### A1b+（Context Consumes 截断审计）

- 任一 `context.consume()` 因 `token_budget` 截断时，必须在 `audit_log` 记录上游维度、过滤条件、原始数量、注入数量和截断策略。
- 高严重度 findings 必须优先保留；截断未记录为 WARN。

### A1c（Tool Execution Audit）

A1c 在 Phase 1.5 后、Verdict 前执行。它只复核工具证据链，不替代 scanner 自身判断；审计失败时不得进入正常报告结论，必须输出 blocked/unverified 状态和修复建议。强制复核门禁仅有 A1c，由 Orchestrator 执行确定性合约审计。

通用检查：

- 每个声明需要外部工具的 scanner 都必须提供工具 probe JSON、`tool_invocations`、parser 结果和 scanner findings 的引用关系。
- 每个输入文件必须有结果、明确跳过原因或明确失败原因；缺少任一输入文件的工具结果为 WARN，影响必检维度时为 FAIL。
- `tool_invocations` 必须记录 command、exit_code、stderr_summary、parser、classification。
- 降级必须满足 `confirmed_unavailable` + `unavailable_proof`，或 `user_approved_degraded` + `user_approval_ref`。
- `invocation_error`、`parse_error`、usage error、参数错误、parser 失败不得写成 degraded。

ELF 专项检查：

- probe 的 `input_total` 必须等于 `result_total` 且 `coverage_complete=true`；`ready + degraded + blocked + unverified + skipped` 必须等于输入总数，否则 A1c FAIL。
- 若 `elf_files > 0` 且 `checksec 可用`，则每个 ELF 必须有 checksec 结果；有 ELF 输入、checksec 可用但缺少 checksec 结果：A1c FAIL。
- 若 ELF probe 使用 `readelf` fallback，必须存在 `checksec_state=confirmed_unavailable`、`fallback_reason=checksec_confirmed_unavailable` 和 `unavailable_proof`；readelf fallback 缺少 confirmed_unavailable proof：A1c FAIL。
- tool invocation_error 或 parse_error 被写成 degraded：A1c FAIL。
- probe `status=blocked` 时，ELF scanner 只能对 `results[].status=ready` 的已验证子集生成结果，并必须同时生成维度 blocked/unverified 状态；不得把已验证子集表述为“所有 ELF 通过”。`unverified/skipped/blocked` 文件不得产出 PASS 矩阵。

Integrity 专项检查：

- RPM 必须通过 `scripts/rpm_integrity_probe.py` 检查；禁止直接依赖本地化 `rpm -K` 文本生成结论。
- probe `status=ready` 只表示输出已分类，不表示签名通过；必须按 `results[].verification_status` 映射结论。
- `bad_digest/bad_signature` 必须生成 FAIL，`unsigned` 必须生成 WARN，`missing_key/untrusted_key` 必须保持 needs_human，未知或 parser 失败必须 blocked/unverified。
- `input_total != result_total`、`coverage_complete=false` 或工具调用证据缺失：A1c FAIL。

### A2（Verdict 审计）

- 所有裁决包含 `confidence` 和 `verdict_reasoning`：PASS。
- 部分缺失：WARN，重新补充。
- 大面积缺失：FAIL，标记为 `unverified`。

### A2b（Redline 去重与追溯审计）

- 每条 `FAIL` / `WARN` finding 的 `redline_clause` 和 `rl_ids` 必须与本维度条款一致。无红线映射时显式使用 `null` 和 `[]`。重复 ID、非法条款或错误绑定属于数据校验失败（4），保留脱敏诊断，禁止发布完成标记。
- 跨维度去重与优先级以 `references/verdict-rules.md` 为准（本文件不重复展开）。

### A3（Report 审计）

- 所有字段完整、数据一致、质量达标：PASS。
- 部分字段需补充：WARN，标记后输出。
- 缺失 finding 或 schema 校验失败：FAIL，保留诊断，修正输入后重新生成。

### A4（渲染审计）

- Phase 3 必须经 `scripts/report_pipeline.py` 批量调用 `scripts/build_report_values.py`、`scripts/render_template.py` 和 `scripts/audit_render.py` 的内部函数。共享输入每批读取一次，按顺序准备模板数据、渲染 `[[UPPER_SNAKE_CASE]]` 占位符并核查残留。单工具接口供排查使用。详见 `references/render-audit.md`。
- 渲染输出中残留任何 `[[NAME]]` 占位符：必填缺失记 FAIL，可选 / 未知缺失记 WARN。必要信息全部写入 `*.missing.json` sidecar。
- A3 与 A4 只判断报告能否发布。单工具 A4 warn 保留渲染备注。批量发布要求 A4 为 `pass`，否则先修正输入或模板。核对 A3c 清单和本批次完成标记后才可宣告产物齐全。检查范围、业务结论与发布状态见 `orchestration/reporter.md`。

### A3b（Redline 40 条覆盖矩阵审计）

- 综合报告必须根据 `references/redline-mapping.md` 输出 40 条覆盖矩阵：`clause_id`、`automation`、`profile_min`、`scanner_dims`、`finding_ids`、`manual_note`、`coverage_status`。
- automated/partial 项链接到实际 finding 或明确说明“未发现问题/无适用输入/降级未验证”。
- manual 项进入人工检查清单，不计入 automated FAIL 总数。
- 40 条缺任一条为 FAIL；automated/manual 重复计数为 FAIL。

## Agent 派发约束

- 每个 scanner 的独立或逻辑 session 只加载自己负责的 scanner 文件（见上方加载白名单）。
- scanner session 上下文只包含自身规则、分配文件列表、scope 为 `shared/local` 的 `meta.references`、finding-schema、compact consumed findings；scope=`tool` 的 reference 只能由本地脚本读取，禁止注入模型。
- 禁止使用 `python3 <<'PYEOF'` 等 heredoc 临时实现多维 findings 转换、grep evidence 解析、补齐缺失维度或覆盖既有 findings。`safe_grep_result` 必须按 `schema_version` 由 `scripts/summarize_grep_evidence.py` 消费，样本文本字段为 `samples[].match`；关键词命中只形成待复核 candidate，不得直接宣称后门/恶意代码 finding。转换逻辑必须进入版本化脚本并通过 `py_compile`、lint、单元测试和 finding schema 校验。
- findings 缺失、工具失败或输入不足时只能记录 `blocked/degraded/skipped/unverified` 覆盖状态；不得创建 `file=N/A`、无工具证据的默认 PASS，也不得用“匹配数量”声称全部样本已经安全评估。
- 单次传给模型的单维 finding 上限 200。超限按 `references/scanner-output-limits.md` 聚合，保留原始 evidence 文件并在 audit_log 记录 `original_count`、`emitted_count`、`truncated_count` 和策略。
- 单个分片不超过 50 个文件。
- 每个维度最多 8 个并发 agent，总 agent 上限 16。
- 首次执行不等待。幂等操作遇到临时 I/O 错误或超时，最多重试 2 次，依次等待 5s、15s。记录原因与实际次数，避免调用方和工具重复重试。
- 不得向终端或用户回显已读 reference/scanner 全文。

## 错误传播

```text
文件错误 -> Agent 错误 -> Phase 错误 -> 扫描错误
 (跳过)    (重试)       (降级)      (部分输出)
```

文件错误影响相应文件的覆盖，全部文件失败才按 Agent 失败处理。维度失败率按 A1 判定，必要步骤阻断、权限不足和完整性异常不得按普通文件错误处理。

## Phase 级降级策略

| Phase | 降级行为 |
|-------|---------|
| Phase -1 | 终止扫描，输出错误报告和安装指南（degraded 状态仅当用户明确同意时设置） |
| Phase -0 | SRPM/RPM 物化失败时继续输出输入完整性和错误报告；源码侧 scanner 标记 degraded，`overall_redline_assurance=blocked` |
| Phase 0 | 终止扫描，输出错误报告和路径检查建议 |
| Phase 1 | 收集已完成结果，跳过失败维度，输出部分报告 |
| Phase 2 | 保留已有有效裁决，未验证的记录标为 `unverified` 并说明原因 |
| Phase 3 | 在 `security-reports/` 保留脱敏诊断和已确认的结果，不发布完成标记。终端仅输出降级状态和报告目录 |

## 重试约束

```yaml
max_retries: 2
retry_backoff: [0s, 5s, 15s]
retry_timeout_multiplier: 1.5
phase_timeouts:
  preflight: 60s
  reconnaissance: 120s
  scan: 600s
  verdict: 300s
  report: 120s
cascade_failure_threshold: "profile_dimension_count * 0.30"
partial_degradation_threshold: 2
```

## Redline 扩展降级矩阵

| 工具/输入 | 不可用/异常 | 降级路径 | 最终状态 |
|----------|------------|---------|----------|
| OSV / grype / trivy | 工具或离线数据缺失，禁止联网补取 | 使用 manifest/SBOM 静态证据与内置风险提示 | WARN + `audit_log` |
| ClamAV | 缺失 | `fileleak` 对病毒/木马项降级为人工项 | WARN |
| `communication_matrix_path` | 不存在或格式错误 | 仅输出 `port_inventory`，暂不判定通信矩阵是否一致 | WARN |
| semgrep / SAST 工具 | 缺失 | `secure-coding` 仅执行 grep/pattern 规则 | degraded |
| rpm / debsigs / cosign | 缺失 | `integrity` 标记 `needs_human` / `unverified` | WARN |
| redline mapping/spec 不一致 | 40 条覆盖校验失败 | 停止报告生成，要求重新导出/修正 mapping | FAIL |
| `context.consume()` 截断 | token_budget 不足 | 高 severity 优先并记录 A1b+ audit_log | WARN |

## 关键原则

1. 保留已完成部分的结果和证据，单列未检查的范围。
2. 报告记录每次失败或降级的原因和影响。无法生成报告时保留脱敏诊断。
3. 报告及 `detail`、`suggestion`、`verdict_reasoning` 均使用简体中文。
