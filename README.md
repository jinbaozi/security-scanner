# 安全合规扫描器（Security Compliance Scanner）

Pi Agent、OpenCode、DeepSeek Harness（dsh）、Codex 和 Claude Code 可以按阶段加载本项目的说明，调用 Python 脚本检查交付物。40 条安全红线中，1 条由程序检查，25 条还需人工判断，14 条由人工核实。

## 项目简介

检查对象包括源码、配置、脚本、交付包和 ELF 二进制文件。报告固定 13 份维度独立详细报告，profile 跳过的维度也会生成占位报告。例如，`redline-binary` 只检查 4 个维度，其余 9 份报告说明未查原因。

适用场景：

| 场景 | 说明 |
|------|------|
| 开发者自检 | 在提交或交付前发现明显安全合规问题 |
| 安全审计 | 对交付包进行结构化复核 |
| AI 辅助审查 | 由客户端安排预检、输入准备、文件分类、检查、复核和报告生成 |

支持目标：

- C/C++、Go、Python、Shell、Java、JavaScript、YAML/XML/JSON 等源码和配置。
- 源码 + ELF 二进制混合目录。
- 包含脚本、证书、日志、临时文件的交付包目录。
- `.src.rpm`、`.rpm` 及包含这两种包的目录。二进制包解包后检查文件系统。SRPM 须经授权，在隔离环境执行 `%prep` 后检查源码。

## 扫描维度

| # | 维度 | 检查内容 |
|---|------|----------|
| 1 | ELF 安全编译 | Stack Canary、NX、RELRO、PIE、BIND_NOW、Strip、RPATH/RUNPATH、FORTIFY_SOURCE |
| 2 | 公网地址 | 硬编码公网 URL、IP、域名、邮箱；HTTP 明文外部地址 |
| 3 | 口令和硬编码 | 明文密码、API Key、Token、私钥、编码凭证、配置文件凭证 |
| 4 | 未公开接口 | 大段注释中的隐藏调试能力、未公开接口、后门说明、敏感内部信息 |
| 5 | 敏感文件泄露 | `.env`、私钥、证书密钥、日志、临时文件、备份文件、core dump |
| 6 | 文件权限 | setuid/setgid、world-writable、异常可执行脚本 |
| 7 | 密码学合规 | 对称/非对称/Hash 算法、伪加密、随机数 API、不安全协议、库版本知识库匹配 |
| 8 | 网络协议与端口 | 通信协议（SSHv2/TLS1.2/TLS1.3）、监听端口、核对通信声明与实际配置 |
| 9 | 组件基础档案 | 架构类型、默认账号、个人数据处理、root 启动需求、核对申报信息与检查记录 |
| 10 | 依赖组件风险 | 依赖清单、锁文件、嵌入库、版本与已知漏洞风险 |
| 11 | 安全编码规范 | 危险 API、输入校验、资源管理、异常处理等编码风险 |
| 12 | 完整性校验 | 交付物校验和、签名、来源可信与篡改风险 |
| 13 | 内容合规 | 文档、界面文字、地图资源和敏感文本。许可证及合规声明风险须人工复核 |

## Scan Profiles

`scan_profile` 决定 Phase 1 计划检查哪些维度。

| Profile | 维度范围 | 说明 |
|---------|----------|------|
| `redline-p0` | `elf`、`url`、`secret`、`comment`、`fileleak`、`permission`、`crypto`、`network`、`component-info`、`dependency` | 红线扫描，覆盖 10 个核心维度 |
| `redline-full` | `elf`、`url`、`secret`、`comment`、`fileleak`、`permission`、`crypto`、`network`、`component-info`、`dependency`、`secure-coding`、`integrity`、`content-compliance` | 完整红线扫描（默认），覆盖全部 13 维 |
| `redline-binary` | `elf`、`fileleak`、`permission`、`dependency` | 面向二进制或交付包的快速扫描 |

范围名称无效时停止执行，不进入 Phase 1。注册表找不到计划内的维度时，报告会列出覆盖缺口。

## 系统要求

运行需要 **Python 3.10 或以上版本**。客户端须能执行命令、读取规则和目标、写入独立的报告目录。没有子会话时，客户端逐个维度检查。模型由客户端选择。

预检用 `--agent` 指定[客户端 ID](#使用方式)，用 `--capabilities` 传入实际授权的能力。必需项为 `command,read_target,read_skill,write_report`。支持子会话时追加 `subagent`。访问权限由宿主控制。

| 任务 | 所需环境 |
|------|----------|
| 预检、普通目录清单、检查计划、报告与核验 | Python 标准库。支持 `python3 -BS`，不依赖 `grep`、`find`、`file`、`stat` 或网络 |
| ELF 专项 | 优先使用 `checksec`。确认不可用后使用 `readelf` 和 `file`，注明未覆盖项 |
| RPM 解包与校验 | 解包需要 `rpm2cpio`、`cpio`。包校验需要 `rpm` |
| SRPM 源码准备 | 另需 `rpmbuild`，以及构建脚本用到的 `patch`、`tar` 等工具 |
| 旧式 YAML 配置 | 需要 PyYAML。可在有 PyYAML 的环境用 `yaml.safe_load` 读取，再用 `json.dumps` 转为 UTF-8 JSON，保留原路径 |
| 开发和维护 | [独立报告验收](#离线验收)只用 Python 标准库。完整测试套件需 pytest，旧格式兼容测试另需 PyYAML。Excel 导入需 openpyxl |

缺少专项工具只影响相关检查。扫描过程中禁止安装软件或联网。

SRPM 的 `%prep` 会执行包内脚本。`--allow-prep` 表示用户已授权，`--isolated-prep` 表示宿主已提供输入只读、断网、非特权的隔离环境。两个参数本身不能建立隔离。缺少依赖时，须另行授权并在扫描环境外准备。

## 使用方式

把整个目录放到项目根目录下的 `.agents/skills/security-scanner/`，确保入口文件为 `SKILL.md`。Pi、OpenCode、dsh 与 Codex 可共用这一份。Claude Code 使用 `.claude/skills/security-scanner/`。同一客户端只选一个路径，以免加载旧版本。宿主不支持软链接时，复制整个目录并设为只读。

| 客户端 | 预检 ID | 调用示例 |
|---|---|---|
| Pi Agent | `pi` | `/skill:security-scanner` 后接目标和范围 |
| OpenCode | `opencode` | `@security-scanner` 后接目标和范围 |
| DeepSeek Harness | `dsh` | 在启用本地技能和加载工具的会话中发出下方请求 |
| Codex | `codex` | `$security-scanner` 后接目标和范围 |
| Claude Code | `claude-code` | `/security-scanner` 后接目标和范围 |

**验证范围**　五个客户端均仅做了模拟验证，覆盖目录布局、权限声明和调用参数。尚未在真实客户端验证技能发现、授权弹窗和模型执行效果。

接入参考文档见 [Pi](https://docs.pi.dev/latest/skills)、[OpenCode](https://opencode.ai/docs/skills) 和 [DeepSeek Harness](https://deepseek-harness.github.io/deepseek-harness/en/reference/subsystems/skills)。

### 通用提示词模板

```text
请使用 security-scanner 对当前目录执行 redline-full 安全合规扫描。
请严格按 Phase -1 环境预检、Phase -0 输入物化、Phase 0 发现、Phase 1 扫描、Phase 2 裁决、Phase 3 报告生成执行。
请在 security-reports/ 生成综合 Markdown、综合 JSON、component-info summary JSON 和 13 份维度独立详细 Markdown 报告。逐项说明跳过、降级或失败的原因。
```

要缩小检查范围，可把 `redline-full` 换成[其他预设](#scan-profiles)。

### Claude Code

在目标项目中挂载 skill：

```bash
cd /path/to/project
mkdir -p .claude/skills
ln -s /abs/path/to/security-scanner .claude/skills/security-scanner
claude
```

会话内显式调用：

```text
/security-scanner
请使用 security-scanner 对当前目录执行 redline-full 安全合规扫描。
```

### Codex

在目标项目中挂载 skill：

```bash
cd /path/to/project
mkdir -p .agents/skills
ln -s /abs/path/to/security-scanner .agents/skills/security-scanner
codex --cd /path/to/project
```

会话内显式调用：

```text
$security-scanner
请使用 security-scanner 对当前目录执行 redline-full 安全合规扫描。
```

单次调用示例：

```bash
codex --cd /path/to/project '$security-scanner 请使用 security-scanner 对当前目录执行 redline-full 安全合规扫描。'
```

### OpenCode

在目标项目中挂载 skill：

```bash
cd /path/to/project
mkdir -p .opencode/skills
ln -s /abs/path/to/security-scanner .opencode/skills/security-scanner
opencode
```

会话内提示：

```text
@security-scanner 对当前目录执行 redline-full 安全合规扫描。
```

非交互示例：

```bash
opencode run "使用 security-scanner skill 对当前目录执行 redline-full 安全合规扫描。"
```

### Pi Agent

全局或项目挂载 skill：

```bash
# 全局
mkdir -p ~/.pi/agent/skills
ln -s /abs/path/to/security-scanner ~/.pi/agent/skills/security-scanner

# 或项目内（需信任项目）
cd /path/to/project
mkdir -p .pi/skills
ln -s /abs/path/to/security-scanner .pi/skills/security-scanner
```

也可共用 `.agents/skills/security-scanner`。如需指定路径，运行以下命令：

```bash
pi --skill /abs/path/to/security-scanner
```

Pi 可从任意待检查目录启动。脚本和模板相对 `SKILL_ROOT` 定位。以下旧版命令只检查资源与路径，不启动扫描。正式运行须按客户端授权传入 `--agent` 和 `--capabilities`。

```bash
python3 -B /abs/path/to/security-scanner/scripts/pi_preflight.py \
  --target /abs/path/to/target \
  --output-json /abs/path/to/target/security-reports/pi-preflight.json
```

Pi 没有子会话工具时，依次检查各维度，每完成一项便保存结果。不得递归启动 `pi`。

提示词：

```text
请使用 security-scanner 对当前目录执行 redline-full 安全合规扫描。
```

### DeepSeek Harness（dsh）

在 Git 项目根目录使用 `.agents/skills/security-scanner/SKILL.md`，或使用优先级更高的 `.dsh/skills/security-scanner/SKILL.md`。两者选一，目录中间不要再加分类层。未使用 Git 时以启动目录为准。确认当前配置启用了 `dsh-skill-filesystem` 和 `dsh-tool-skill`，再使用通用提示词。

## 执行流程

```text
Phase -1: 环境预检
  -> 检测依赖、运行时和降级路径

Phase -0: 输入物化
  -> 普通目录记录原路径，RPM 解包。SRPM 在授权和隔离条件下执行 %prep

Phase 0: 发现阶段
  -> 基于物化后的 source_roots / binary_roots 分类文件、生成 Scan Plan

Phase 1: registry 调度扫描
  -> discover_scanners() 自动发现 scanner
  -> 与 scan_profile 维度集合取交集
  -> topological_order() 按 consumes 依赖排序
  -> 通过 ScanContext 在 scanner 间中转 findings

Phase 2: 裁决阶段
  -> 对中低置信度 findings 进行上下文复核

Phase 3: 报告生成
  -> 输出终端摘要、两份业务 JSON 和 Markdown 报告，核对本次文件清单
```

Phase 1 只调度注册表中符合范围的维度。范围外记为 `skipped_by_profile`，输入不适用记为 `skipped_by_condition`，计划内缺失的维度记为 `missing_profile_dimension`。

审计检查点：

| 检查点 | 阶段 | 重点 |
|--------|------|------|
| A-0 | Materialize | 输入类型识别、SRPM `%prep` 物化、binary RPM 文件系统视图、source_roots / binary_roots 完整性 |
| A0 | Recon | 覆盖率、分片大小、目录完整性 |
| A1 | Scan | scanner 完成状态、schema 合规性、失败阈值 |
| A2 | Verdict | `confidence`、`verdict`、`verdict_reasoning` 完整性 |
| A3 | Report | 字段完整性、数据一致性、内容质量、覆盖完整性 |
| A3b | Redline | 逐条核对 40 条红线的覆盖状态与人工事项 |
| A3c | Report Manifest | 核对本批报告、业务 JSON、审计文件和附卷 |
| A4 | Render | 检查未替换的模板占位符 |

## 输出格式

**最终汇总报告 + 13 个维度独立详细报告**

先看汇总中的检查结论、覆盖缺口与待复核项。点击专项报告查看位置、证据和建议。

| 输出 | 文件名模式 |
|------|------------|
| 终端摘要 | 直接输出扫描统计、严重度统计、裁决统计和报告路径 |
| 综合 Markdown 报告 | `security-reports/security-scan-report-{component_name}-{date}.md` |
| JSON 结构化数据 | `security-reports/security-scan-report-{component_name}-{date}.json` |
| 安全编译专项报告 | `security-reports/report-安全编译-{component_name}-{date}.md` |
| 公网地址专项报告 | `security-reports/report-公网地址-{component_name}-{date}.md` |
| 口令硬编码专项报告 | `security-reports/report-口令硬编码-{component_name}-{date}.md` |
| 未公开接口专项报告 | `security-reports/report-未公开接口-{component_name}-{date}.md` |
| 敏感文件泄露专项报告 | `security-reports/report-敏感文件泄露-{component_name}-{date}.md` |
| 文件权限专项报告 | `security-reports/report-文件权限-{component_name}-{date}.md` |
| 密码学专项报告 | `security-reports/report-密码学-{component_name}-{date}.md` |
| 网络协议与端口专项报告 | `security-reports/report-网络-{component_name}-{date}.md` |
| 组件档案专项报告 | `security-reports/report-组件档案-{component_name}-{date}.md` |
| 依赖与漏洞专项报告 | `security-reports/report-依赖与漏洞-{component_name}-{date}.md` |
| 安全编码专项报告 | `security-reports/report-安全编码-{component_name}-{date}.md` |
| 完整性专项报告 | `security-reports/report-完整性-{component_name}-{date}.md` |
| 内容合规专项报告 | `security-reports/report-内容合规-{component_name}-{date}.md` |
| 组件档案 summary JSON | `security-reports/component-info-summary-{component_name}-{date}.json` |

目标为目录时，报告默认写入目标下的 `security-reports/`。目标为文件时，写入其父目录下的同名目录。可指定外部目录。报告目录必须在规则目录之外。

`report-pipeline.json` 记录发布批次。用 `scripts.report_publish.verify_publication(path)` 核验完成标记和文件散列，包括两份业务 JSON、主报告与审计、附卷与审计。报告流程退出码 0 表示产物已核验且覆盖完整，3 表示报告已发布但覆盖有缺口。是否发现问题请看 `conclusion`。已确认的失败不会因其他维度缺少证据而消失。

### Finding Schema

扫描、裁决和报告阶段共用同一份[检查记录格式](references/finding-schema.md)。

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
  "detail": "NX 位未设置，堆栈可执行，存在安全风险",
  "suggestion": "编译时添加 -Wl,-z,noexecstack 链接参数",
  "evidence": "checksec 输出: NX disabled",
  "redline_clause": "11.2.1",
  "rl_ids": ["RL-260"]
}
```

字段约束：

| 字段 | 说明 |
|------|------|
| `dimension` | `comment`、`url`、`secret`、`fileleak`、`permission`、`elf`、`network`、`crypto`、`component-info`、`dependency`、`secure-coding`、`integrity`、`content-compliance` |
| `line` | 源码行号用整数，注释范围可用字符串（如 `"36-50"`），不适用时填 `null` |
| `status` | `PASS`、`WARN`、`FAIL` |
| `severity` | `critical`、`high`、`medium`、`low`、`info` |
| `confidence` | `high`、`medium`、`low` |
| `verdict` | `confirmed`、`suspected`、`rejected`、`needs_human`、`unverified` |

`line` 字段按维度解释：

| 维度 | line 类型 | 示例 |
|------|-----------|------|
| `comment` | `string` | `"36-50"` |
| `url` | `integer` | `45` |
| `secret` | `integer` | `32` |
| `fileleak` | `null` 或 `integer` | `null` |
| `permission` | `null` 或 `integer` | `null` |
| `elf` | `null` 或 `integer` | `null` |
| `network` | `integer` 或 `null` | `9` |
| `crypto` | `integer` 或 `null` | `4` |
| `component-info` | `integer` 或 `null` | `5` |
| `dependency` | `integer` 或 `null` | `12` |
| `secure-coding` | `integer` 或 `string` | `"18-24"` |
| `integrity` | `null` 或 `integer` | `null` |
| `content-compliance` | `integer`、`string` 或 `null` | `"LICENSE:12"` |

## 项目结构

每个检查维度有独立目录 `scanners/<dim>/`，包含说明 `scanner.md`、配置 `meta.yaml` 和可选的 `references/`。下方列出常用文件。

```text
security-scanner/
├── README.md
├── SKILL.md
├── scripts/
│   ├── pi_preflight.py / config_io.py
│   ├── package_materializer.py / directory_inventory.py
│   ├── normalize_shards.py / validate_shards.py / summarize_scan_plan.py
│   ├── resolve_scanners.py / resolve_artifact.py / safe_grep.py
│   ├── content_compliance_probe.py / elf_hardening_probe.py / rpm_integrity_probe.py
│   ├── report_model.py / report_pages.py / report_publish.py / report_privacy.py
│   ├── build_report_values.py / render_template.py / audit_render.py / report_pipeline.py
│   └── export_redline_spec.py / slice_redline_clauses.py
├── scanners/
│   ├── __init__.py
│   ├── registry/
│   │   ├── __init__.py
│   │   ├── schema.py
│   │   ├── resolver.py
│   │   ├── context.py
│   │   └── tokens.py
│   ├── elf/
│   │   ├── meta.yaml
│   │   ├── scanner.md
│   │   └── references/checksec-guide.md
│   ├── url/
│   │   ├── meta.yaml
│   │   └── scanner.md
│   ├── secret/
│   │   ├── meta.yaml
│   │   └── scanner.md
│   ├── comment/
│   │   ├── meta.yaml
│   │   └── scanner.md
│   ├── fileleak/
│   │   ├── meta.yaml
│   │   └── scanner.md
│   ├── permission/
│   │   ├── meta.yaml
│   │   └── scanner.md
│   ├── network/
│   │   ├── meta.yaml
│   │   ├── scanner.md
│   │   └── references/patterns-network.md
│   ├── crypto/
│   │   ├── meta.yaml
│   │   ├── scanner.md
│   │   └── references/patterns-crypto.md
│   ├── component-info/
│   │   ├── meta.yaml
│   │   ├── scanner.md
│   │   ├── references/architecture-signals.md
│   │   └── references/personal-data-patterns.md
│   ├── dependency/
│   │   ├── meta.yaml
│   │   └── scanner.md
│   ├── secure-coding/
│   │   ├── meta.yaml
│   │   └── scanner.md
│   ├── integrity/
│   │   ├── meta.yaml
│   │   └── scanner.md
│   └── content-compliance/
│       ├── meta.yaml
│       └── scanner.md
├── orchestration/
│   ├── router.md
│   ├── orchestrator.md
│   ├── reconnaissance.md
│   └── reporter.md
├── references/
│   ├── allowlists.md
│   ├── dependency-check.md
│   ├── finding-schema.md
│   ├── verdict-rules.md
│   ├── library-vuln-caps.md
│   ├── red-line-rules.md
│   ├── redline-mapping.md
│   └── redline-spec.md
├── templates/
│   ├── report-manifest.yaml
│   ├── report-comprehensive.md
│   ├── report-安全编译.md
│   ├── report-公网地址.md
│   ├── report-口令硬编码.md
│   ├── report-未公开接口.md
│   ├── report-敏感文件泄露.md
│   ├── report-文件权限.md
│   ├── report-密码学.md
│   ├── report-网络.md
│   ├── report-组件档案.md
│   ├── report-依赖与漏洞.md
│   ├── report-安全编码.md
│   ├── report-完整性.md
│   └── report-内容合规.md
└── tests/
    ├── fixtures/
    └── test_*.py
```

## 配置与自定义

### 扩展新维度

注册表从 `scanners/<dim>/` 读取 `meta.yaml` 和 `scanner.md`，按 `consumes` 排序。调整维度范围时，须同步更新 `scripts/config_io.py` 中的维度和范围、条款映射、模板、报告清单与测试。只添加目录会导致预检不通过。

新维度需要上游结果时，在 `meta.yaml` 的 `consumes` 中声明依赖。用 `inject_as: data`、`severity_filter` 和 `token_budget` 指定传递方式、严重度范围和 token 预算。`ScanContext` 将上游结果作为数据放入用户消息，不得写入系统提示词。

维度专用资料放在 `scanners/<dim>/references/`，用相对路径引用。跨维度或跨阶段的资料放在顶层 `references/`。

| 共享资料 | 使用阶段 |
|----------------|--------|
| `references/allowlists.md` | 各维度在 `meta.yaml` 中声明 |
| `references/finding-schema.md` | Phase 1.5 / 2 / 3 按需读取 |
| `references/red-line-rules.md` | 维护各维度的匹配规则。扫描会话不得直接读取 |
| `references/library-vuln-caps.md` | crypto、network 等按 `meta.yaml` 声明引用 |
| `references/dependency-check.md` | Phase -1 环境预检 |
| `references/verdict-rules.md` | Phase 2 裁决 |
| `references/redline-mapping.md` / `redline-spec.md` | 报告阶段核对条款覆盖（A3b） |

### 白名单和排除规则

编辑 `references/allowlists.md` 可以扩展：

- 标准协议命名空间白名单，如 W3C、SOAP、OASIS。
- 语言/框架强制引用白名单，如 Go import、npm/PyPI/Maven 仓库引用。
- 回环地址和 RFC 1918 私有地址规则。
- 第三方、生成代码和构建产物排除规则。
- 项目自定义白名单和排除项。

### 降级策略

工具缺失或检查中断时，按下列文件确定哪些步骤仍可执行。

- `references/dependency-check.md`
- `orchestration/orchestrator.md`
- 各维度 scanner 的“异常处理”或“降级策略”段落

普通目录按文件头和扩展名分类，权限取自文件元数据。大目录拆成分片后分批处理，不能为提速跳过检查。`checksec` 确认不可用时，才允许用 `readelf` 和 `file` 补查。

## 离线验收

在仓库根目录运行以下命令。只需 Python 标准库，无需安装 pytest 或启动 AI 客户端。

```bash
python3 -BS tests/test_offline_reports.py
```

验收使用合成记录，检查三种范围、报告链接、分页边界、脱敏、异常输入和批次重发。客户端模拟验证另计。

## 测试夹具

测试夹具位于 `tests/fixtures/`：

| 路径 | 用途 |
|------|------|
| `elf-test/compile-test.sh` | 在 Linux/ELF 工具链环境下生成不同安全属性的 ELF 样本 |
| `source-test/url-test-samples.go` / `.py` | URL、IP、邮箱提取和白名单过滤样本 |
| `source-test/secret-test-samples.py` / `config-test.yaml` | 口令、密钥、私钥和配置凭证样本 |
| `source-test/comment-test-samples.c` | 长注释、隐藏调试和未公开接口样本 |
| `fileleak-test/setup-fileleak.sh` | 生成敏感文件泄露测试目录 |
| `permission-test/setup-permissions.sh` | 生成权限异常测试目录 |
| `crypto-test/` | 密码学算法、随机数 API、不安全协议和库依赖样本 |
| `network-test/` | 网络协议、监听端口、TLS/SSH 配置和声明对账样本 |
| `component-info-test/` | 组件基础档案单维度样本，覆盖架构、默认账号、个人数据和 root 需求信号 |
| `source-test/full-test/` | 覆盖 URL、Secret、Comment、FileLeak、Permission 的端到端小项目 |
| `full-test-component-info/` | 覆盖 component-info 综合对账和 summary 输出的端到端小项目 |
| `expected/url-expected.json` | 公网地址维度 baseline |
| `expected/secret-expected.json` | 口令和硬编码维度 baseline |
| `expected/comment-expected.json` | 未公开接口维度 baseline |
| `expected/fileleak-expected.json` | 敏感文件泄露维度 baseline |
| `expected/permission-expected.json` | 文件权限维度 baseline |
| `expected/elf-expected.json` | ELF 安全编译维度 baseline |
| `expected/crypto-expected.json` | 密码学合规维度 baseline |
| `expected/network-expected.json` | 网络协议与端口维度 baseline |
| `expected/component-info-expected.json` | 组件基础档案 findings baseline |
| `expected/component-info-summary-expected.json` | 组件基础档案 summary JSON baseline |

以下命令在仓库的上一级目录运行，仅校验脚本语法和样例 JSON 格式。

```bash
bash -n security-scanner/tests/fixtures/elf-test/compile-test.sh
bash -n security-scanner/tests/fixtures/fileleak-test/setup-fileleak.sh
bash -n security-scanner/tests/fixtures/permission-test/setup-permissions.sh
python3 -m json.tool security-scanner/tests/fixtures/expected/url-expected.json >/dev/null
```

生成 ELF 样本需要 Linux/ELF 工具链。macOS 的默认编译目标为 Mach-O，不能直接用作这些测试的 ELF 样本。

## 常见问题

### 怎样启动整套检查？

在客户端中选择目标路径和检查范围，按[通用提示词](#通用提示词模板)发起检查。各阶段脚本也可单独调用，完整流程由客户端组织。

### 可以只扫一个维度吗？

可以在请求中指定维度，例如“只检查文件权限”。保留所选范围和用户限制，记录实际执行的维度。未查的内容须说明原因，不能声称已完成整个范围的检查。

### 低置信度发现如何处理？

裁决阶段会核对中低置信度记录的上下文。疑似、待人工确认和未验证的记录分开列出。已排除项只进入审计，检查通过的证据不计入问题总数。

### 多个维度发现同一问题时怎么计数？

例如，`crypto` 和 `secret` 同时命中一段凭证时，由 `secret` 报告凭证泄露，`crypto` 只保留算法或协议问题。合并依据见[跨维度去重规则](references/verdict-rules.md#跨维度去重权威)。

### 在哪里查看组件档案？

打开汇总报告的“检查范围”，点击“组件档案”查看 JSON。要核对协议、端口或算法的申报信息，请对照网络、密码学和组件档案专项报告。

### 档案字段缺失时怎么处理？

`AUTO` 表示多项证据一致，`INFERRED` 表示依据有限、仍需核实。缺少资料时查看 `missing_fields`，标为 `MISSING` 的字段须由人工补充。仅在确认不适用时标注“不适用”。

## 说明

扫描可能误报或遗漏。建议人工复核 `critical` 和 `high` 问题。`needs_human` 和 `unverified` 记录须经人工确认，才能作为整改依据。
