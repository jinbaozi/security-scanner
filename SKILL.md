---
name: security-scanner
description: >
  对用户指定的源码、配置、ELF 和 RPM/SRPM 做安全合规检查。适用于安全扫描、合规检查、安全审计、组件档案和专项检查。按 13 个维度核对 40 条红线，输出中文报告。
---

# 安全合规扫描器 (Security Compliance Scanner)

Pi Agent、OpenCode、DeepSeek Harness（dsh）、Codex 和 Claude Code 共用一套流程。Phase 3 必须生成最终汇总报告 + 13 个维度独立详细报告。

## 任务完成条件（硬门禁）

各维度 JSON 仅供后续处理。报告生成后，逐项核对以下完成条件。

1. 已执行 `$SKILL_ROOT/scripts/report_pipeline.py`，返回 0 或 3。
2. 已按 `templates/report-manifest.yaml` 生成 **14 份 Markdown** 主报告。
3. `$REPORT_ROOT/report-pipeline.json` 中 `completed` 为真且 `report_count == 14`。每个 `rendered` 文件都有对应审计。
4. A3c 已核对 2 份业务 JSON、全部主报告、附卷及各自审计。用 `scripts.report_publish.verify_publication(path)` 校验本批次的 `run_id` 和文件散列。
5. Phase -1 建立的 SKILL 完整性基线在各 Phase 边界及最终校验均为 `pass`，不存在新增、删除或内容变化。

任一条件不满足时，任务状态必须为 `INCOMPLETE`。不得用部分文件或模型自行撰写的报告代替发布核验。核验通过后，分别说明检查结论、覆盖缺口与报告位置。退出码 3 表示覆盖有缺口。

## 终端输出契约

每个 Phase 最多输出 1 行终端状态，最终终端摘要最多 8 行。不得向终端输出完整 JSON、原始 findings、大段 stdout/stderr 或文件清单。脱敏后的完整数据必须写入 security-reports/ 下的 JSON、审计日志和 Markdown 报告。不得回显已读文件全文。

## 触发条件

用户请求安全扫描 / 合规检查 / 安全审计，或 ELF / 公网地址 / 口令 / 未公开接口等专项检查时激活。用户必须提供扫描目标路径（相对路径先转为绝对路径）。

## 客户端、路径与能力

- 运行环境需 Python 3.10+。根据已加载的 `SKILL.md` 解析真实父目录 `SKILL_ROOT`。工具、规则和模板都从这里读取。以调用目录解析用户输入，得到绝对路径 `TARGET_ROOT`。
- 目标为目录时，默认报告目录为 `$TARGET_ROOT/security-reports/`。目标为包文件时，使用其父目录下的 `security-reports/`。允许指定外部 `REPORT_ROOT`。
- 在 `orchestration/router.md` 选择客户端 ID，核实并传入本次授权的能力。缺少命令执行、目标读取、规则读取或独立报告写入能力，立即标记 `BLOCKED`。能写报告则保留原因，否则仅显示一行。无法启动脚本时由客户端说明原因。
- 启动预检 `python3 -B "$SKILL_ROOT/scripts/pi_preflight.py" --agent "$AGENT" --capabilities "$CAPABILITIES" --target "$TARGET_ROOT" --output-json "$REPORT_ROOT/pi-preflight.json"`。无子会话时按维度串行处理，每维记录断点。禁止递归启动客户端。

## 扫描维度

1. **ELF 安全编译**（elf）
2. **公网地址**（url）
3. **口令和硬编码**（secret）
4. **未公开接口**（comment）
5. **敏感文件泄露**（fileleak）
6. **文件权限**（permission）
7. **密码学合规**（crypto）
8. **网络协议与端口**（network）
9. **组件基础档案**（component-info）
10. **依赖组件风险**（dependency）
11. **安全编码规范**（secure-coding）
12. **完整性校验**（integrity）
13. **内容合规**（content-compliance）

## Scan Profiles

`scan_profile` 默认为 `redline-full`。范围无效时记 `FAIL`，不进入 Phase 1。根据 `discover_scanners()` 结果调度所选维度。计划内缺少的维度须列为覆盖缺口。

| Profile | 维度范围 |
|---------|----------|
| `redline-p0` | elf、url、secret、comment、fileleak、permission、crypto、network、component-info、dependency |
| `redline-full` | 全部 13 维（默认） |
| `redline-binary` | elf、fileleak、permission、dependency |

scan_profile 只影响 Phase 1 扫描调度，不影响 Phase 3 报告产物数量。

## 渐进式披露（强制）

激活后只读本文件与 `orchestration/router.md`。激活时禁止读取完整 `orchestration/orchestrator.md`。每个 Phase 按需读取对应小节，禁止预读全部扫描指引、模板和 `redline-spec.md`。

```text
SKILL.md（本文件）-> orchestration/router.md（紧凑路由）
├── Phase -1 -> references/dependency-check.md
├── Phase -0 -> scripts/package_materializer.py（rpm2cpio/cpio/rpmbuild，按需使用 patch/tar）
├── Phase 0  -> orchestration/reconnaissance.md + directory_inventory.py（普通目录）+ normalize_shards.py + validate_shards.py + summarize_scan_plan.py
├── Phase 1  -> resolve_scanners.py + scanners/<dim>/{meta.yaml,scanner.md}
│              -> 仅 meta.references 声明的文件 + references/finding-schema.md
├── Phase 2  -> references/verdict-rules.md + references/finding-schema.md
└── Phase 3  -> orchestration/reporter.md + templates/report-manifest.yaml
               -> templates/*（按 manifest）+ references/redline-mapping.md
               -> references/redline-spec.md（仅 A3b/综合报告）
```

- 调度、审计、跳过与降级条件见 `orchestration/orchestrator.md`。
- 检查记录的字段定义见 `references/finding-schema.md`。
- 仅在出现风险或需要恢复时加载 `references/agent-runtime-limits.md` 和 `references/abort-recovery.md`。
- `README.md` 供安装和维护时查阅，运行时不加载。

### 读取范围

- 激活时不得加载 `scanners/*/scanner.md`。
- 每个检查会话只读取当前维度的指引，不加载其他维度的 `scanner.md`、全量记录或 `redline-spec.md`。
- 用 `ScanContext.consume(..., compact=True)` 将上游记录作为数据传入用户消息，禁止写入系统提示词。

## SKILL 只读执行边界（强制）

扫描执行期间，`SKILL_ROOT 及其所有子路径均为只读输入`。LLM、subagent、scanner 和运行期脚本不得修改、创建、删除、重命名 `SKILL_ROOT` 下的任何文件或目录，不得在其中写入报告、缓存、checkpoint 或临时文件，也不得执行 `git add/commit/checkout/reset/clean`、`chmod/chown`、补丁应用、格式化或代码生成。

所有输出只写入 `REPORT_ROOT`。其真实路径若等于 `SKILL_ROOT` 或位于其中，立即 `BLOCKED`。检查规则目录本身时，必须指定外部报告目录。发现规则或脚本缺陷时，记录问题并停止或降级，不得就地修复。生产环境必须以只读挂载或等效权限保护 `SKILL_ROOT`。完整性快照只用于检测变化。

扫描过程中禁止联网和自动安装。执行 SRPM 的 `%prep` 需要用户授权和宿主隔离。宿主须保证输入只读、网络断开、以非特权账户运行。依赖由宿主另行授权后在外部准备，扫描器不调用 `dnf`。

## 异常处理总则

1. 每个阶段保存执行结果和断点。
2. 只完成部分检查时，保留已确认的问题和证据，列出未查范围。
3. 记录失败或降级的原因、影响范围和复核办法。
4. 记录超时、错误和空结果。仅对临时 I/O 错误或超时的幂等操作重试，最多 2 次，间隔 5 秒和 15 秒。记录每次原因。参数错误、缺少授权和完整性异常不重试。

## 报告语言

使用简体中文。先说明结论和覆盖范围，再写文件位置、依据、影响与处理建议。证据不足时写清缺少什么。术语、数字、限定条件和证据来源必须准确。不得把模板指令写入报告。

## 工具调用与报告渲染

- 模板占位符统一为 `[[UPPER_SNAKE_CASE]]` 双中括号格式（如 `[[COMPONENT_NAME]]`）。
- 禁止使用 f-string 或 `.format()` 渲染模板。模板中的 `{}` 可能被误当作表达式，未定义的变量会触发 `NameError`。
- 在每个 Phase 边界调用 `$SKILL_ROOT/scripts/measure_context.py`。出现 `risk=critical` 时，停止向模型发送数据并保存部分断点。
- 按 `references/tool-cli-contracts.json` 提供的参数，用 argv 数组调用脚本。2 表示参数错误，3 表示警告或降级，4 表示处理失败，5 表示阻断，6 表示严重异常。禁止猜测参数重试。
- Phase 1 必须使用 `$SKILL_ROOT/scripts/safe_grep.py`。复杂正则通过 `--pattern-file` 传入。`resolve_artifact.py` 从扫描计划解析清单后，将真实路径传给 `--files-file`，指定对应 `--base-root`。禁止进程替换、FIFO、`/dev/fd` 和 shell 拼接正则。不得猜测文件名、擅自递归扫描或在终端回显命中行。
- 禁止对 `scanners/registry` 目录调用 `read` 或 `cat *`；必须使用 `$SKILL_ROOT/scripts/resolve_scanners.py`。
- 内容合规规则只允许由 `$SKILL_ROOT/scripts/content_compliance_probe.py` 在本地加载，规则原文和 raw evidence 不得注入模型。
- Phase 3 把维度执行状态交给 `$SKILL_ROOT/scripts/report_pipeline.py`。脚本批量调用 `build_report_values.py`、`render_template.py` 和 `audit_render.py` 的内部函数。A4 细则见 `references/render-audit.md`。检查记录为空或缺失时，必须核对执行依据。
- 使用 `$SKILL_ROOT/scripts/summarize_grep_evidence.py` 处理匹配样本。关键词命中只列为候选。禁止用临时 heredoc 解析 grep JSON、转换多维结果或补写缺失维度。工具失败或输入不足时记录受影响范围，禁止无依据地判定通过。
- 必填占位符缺失时 `--strict` 模式返回非零退出码；非 strict 模式下缺失保留为 `[[NAME]]` 字面量并写入 `*.missing.json` 供审计追溯。
- 正式报告使用严格模式。缺少必填字段时返回 4，保留诊断并停止发布。禁止用重试、补写通过状态或虚构证据替代缺失字段。
