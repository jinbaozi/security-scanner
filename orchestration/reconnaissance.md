# Phase 0: 发现阶段（Reconnaissance）

> 本文件指导 Recon Agent 执行目录探索、文件分类和分片规划。

## 执行时机

Phase -0 准备好输入后，由一个会话完成文件分类和分片。

## 输入与输出

- 读取 Phase -0 生成的 `materialization.json`。普通目录的类型为 `source_tree`，来源为 `raw_directory`。禁止直接把原始包路径当作检查目录。
- 输出：Scan Plan JSON，包含 `materialization` 对象、物化源码根、二进制根、文件分类、分片、排除项和复杂度评估。

Recon 只能扫描以下根：

- `source_roots[].path`：来源为 `source_prepped` 或 `raw_directory`。
- `binary_roots[].path`：来源为 `binary_rpm`。

SRPM 外层 `Source*.tar.*`、`Patch*`、`.spec` 是物化证据，Source*.tar 不得当作已扫描源码；只有 `%prep` 后的 `source_prepped` 文件可以进入 `source_shards`。

## Step 1: 验证物化目标路径

核对 `materialization.status=ready`、目标路径、来源与目录可读性。普通目录的唯一来源须为与目标一致的 `raw_directory`，且 `binary_roots` 为空。输入不匹配立即停止。包文件与混合目录仍用 Phase -0 给出的各物化根，禁止改用包所在目录。

## Step 2: 目录清单

普通目录在文件分类阶段只遍历一次。每次运行生成新的清单，后续维度复用本次 `file_lists` 与 `source_shards`。目录清单记录路径、类别和权限，不作合规判定。计划的 `scan_profile` 必须与选定范围相同，默认值为 `redline-full`。

```bash
python3 -B "$SKILL_ROOT/scripts/directory_inventory.py" \
  --target "$TARGET_ROOT" --report-root "$REPORT_ROOT" \
  --materialization "$REPORT_ROOT/materialization.json" --profile "$SCAN_PROFILE"
```

脚本把相对路径列表和权限记录放入 `$REPORT_ROOT/recon/` 下的独立目录，写完后发布 `scan-plan.json`。通过 `file_lists.<class>.path` 定位文件。权限记录由 `permissions` 引用，包含路径、来源与数值权限。读不到文件、目录或路径不能按行表示时记录缺口，禁止据此宣告该范围通过。清单不可用时不能回退为递归扫描。空目录返回 5，超过 10,000 个文件返回 3，提示用户确认范围。执行失败时禁止使用旧计划。

对物化后的包按原有根分别建立清单，不调用只接受普通目录的脚本。每个文件保留来源。

- `source_prepped` 对应 SRPM 的 `%prep` 结果。
- `binary_rpm` 对应二进制 RPM 的文件系统。
- `raw_directory` 对应普通目录，不表示已核对 RPM 补丁。

`all`、`elf`、`dependency` 覆盖源码根和二进制根。源码分片只用 `source_prepped`、`raw_directory`，不得把二进制根的源码样文件混入。确有源码交付物，须由编排者明确标记并记录依据。

## Step 3: 文件分类

普通目录按 `directory_inventory.py` 的分类表执行。物化后的包使用同一分类口径，各根的文件列表分开保存。不得把一组根共用的相对路径交给某一个根处理。

| 清单 | 口径 |
|---|---|
| `all` | 目录下的普通文件。排除版本库、虚拟环境、缓存目录、报告目录和本工具目录。不跟随符号链接 |
| `excluded` | 第三方或生成代码、无法分类的文件和读取失败记录。权限与敏感文件检查仍可读取 `all` |
| `elf` | 文件头必须为 ELF magic bytes。可执行位和文件名均不能作判断依据 |
| `source`、`config` | 按现有后缀分类，前 5 行有生成标记的文件单列。公网地址和口令检查均须包含配置 |
| `dependency`、`docker` | 依赖清单与锁文件，以及 Dockerfile、docker-compose.yml、docker-compose.yaml |
| `crypto`、`component-profile` | 前者取源码和配置，后者还包括 Docker 文件 |
| `content-compliance` | 源码、配置和文档资源。其他 UI、地图或语言资源按原规则复核，未识别时列明范围缺口 |
| `rpm` | 普通目录为空，物化包按 Phase -0 提供的 RPM 路径核验 |

网络维度仅在已分类的源码和配置中按原规则筛选，分类脚本不提前执行模式搜索。按需建立 `network` 派生列表并核验。各维度只读取所需清单。原始清单留在报告目录，禁止将完整列表送入模型。

`resolve_artifact.py` 会复核 `file_lists.elf.count` 和文件头。若后续 ELF 检查返回 `skipped/not_elf`，A0 记录分类错误并停止使用该列表，不得将跳过计为通过。

## Step 4: 规模评估与分片

按目录排序后依次分组。小目录可合并，大目录拆分。单个分片的绝对上限 50 个文件。超过 16 个分片时分批串行调度，不得通过增大单片上限进行合并。没有子会话也用同一批次顺序。

生成扫描计划后，用以下脚本拆分过大的分片并校验结果。禁止目测或手工重写路径列表。

```bash
python3 "$SKILL_ROOT/scripts/normalize_shards.py" \
  --input "$REPORT_ROOT/recon/scan-plan.json" \
  --output "$REPORT_ROOT/recon/scan-plan.normalized.json" \
  --report-root "$REPORT_ROOT"
python3 "$SKILL_ROOT/scripts/validate_shards.py" \
  --input "$REPORT_ROOT/recon/scan-plan.normalized.json" \
  --output "$REPORT_ROOT/recon/shard-validation.json"
```

统一退出码为 `0=PASS`、`2=CLI_CONTRACT_ERROR`、`3=WARN/DEGRADED`、`4=FAIL`、`5=BLOCKED`、`6=CRITICAL`；参数与结构错误保留诊断，修正后再运行。总 shard 数超过 16 不属于 FAIL，必须按 validation 的 `execution_batches`（每批最多 16）串行执行。

## Step 5: 生成 Scan Plan

Scan Plan 必须保持紧凑，完整路径写入换行分隔的 list 文件，JSON 只保留路径引用、计数、来源统计和少量样本：

```json
{
  "component_name": "从目录名提取",
  "total_files": 1234,
  "scan_files": 1100,
  "materialization": {"input_kind": "srpm", "status": "ready"},
  "file_lists": {
    "all": {"path": "recon/all-files.txt", "count": 1234, "samples": ["src/main.c"]},
    "elf": {"path": "recon/elf-files.txt", "count": 3, "samples": ["bin/app"]},
    "config": {"path": "recon/config-files.txt", "count": 20, "samples": ["conf/app.yaml"]},
    "dependency": {"path": "recon/dependency-files.txt", "count": 2, "samples": ["go.mod"]},
    "excluded": {"path": "recon/excluded.jsonl", "count": 134, "samples": ["vendor/lib.c"]}
  },
  "source_shards": [
    {
      "id": 0,
      "file_list": "recon/shards/source-000.txt",
      "file_count": 50,
      "origin_counts": {"source_prepped": 50},
      "type": "source",
      "dir": "src/core",
      "samples": ["src/core/main.c"]
    }
  ],
  "estimated_complexity": "small|medium|large|very_large",
  "timestamp": "ISO 8601 格式时间戳"
}
```

严禁把 `all_files`、`source_shards[*].files` 或其他完整绝对路径数组写入 Scan Plan 并注入模型上下文。`scan-plan.json` 必须小于 1 MiB；各维度按 `file_list` 引用分批读取，不把清单正文放进提示词。

生成后创建客户端可读摘要：

```bash
python3 "$SKILL_ROOT/scripts/summarize_scan_plan.py" \
  --input "$REPORT_ROOT/recon/scan-plan.normalized.json" \
  --output "$REPORT_ROOT/recon/scan-plan.summary.json" \
  --sample-size 50 --max-bytes 65536
```

客户端默认只读取 `scan-plan.summary.json` 和 `shard-validation.json`，不得读取完整 Scan Plan 或路径 list 文件。

`file_lists.dependency` 对应 package.json、package-lock.json、requirements.txt、Pipfile.lock、go.mod、go.sum、pom.xml、Cargo.toml、vcpkg.json、conanfile.txt。

Docker、crypto、network、component-profile 等分类同样使用 `{path,count,samples}` 引用独立 list 文件；禁止内嵌全量路径。crypto 来源为 source/config，network 来源为包含端口或协议模式的 source/config，component-profile 来源为 source/config/docker。

`component_name` 取目标路径最后一级目录名。

若 `materialization.status=blocked`，Recon 不得伪造源码覆盖。Recon 应在降级 Scan Plan 中保留 materialization 错误，供 Reporter 说明阻断原因。

## 审计点 A0

Orchestrator 收到 Scan Plan 后验证：

1. 用 `file_lists.all.count` 核对 `total_files`。分片数量之和只与源码数量核对，禁止累加重叠分类。差异必须说明原因，超过 5% 停止使用该计划。
2. 分片大小：必须通过 `validate_shards.py`，每个 shard 的文件数不超过 50。
3. 摘要大小：`scan-plan.summary.json` 不超过 64 KiB。
4. 核对 `directory_count`、`coverage_gaps` 和排除项，检查目录遗漏。

审计结果：

- PASS：进入 Phase 1。
- WARN：记录警告，继续进入 Phase 1。
- FAIL 保存诊断。仅临时 I/O 错误或超时的幂等操作最多重试 2 次，间隔 5 秒和 15 秒。

## 异常处理

| 异常 | 处理 |
|------|------|
| 目标路径不存在 | 立即终止，输出错误信息 |
| 目录为空 | 终止扫描，提示用户检查路径 |
| 文件数超过 10,000 | 警告用户，建议缩小扫描范围或确认继续 |
| 缺少 `file`、`grep`、`find` 或 `stat` | 普通目录使用标准库，不影响清单生成 |
| 某些目录无读取权限 | 跳过无权限目录，记录到 excluded，原因记为 `directory_unreadable` |
| 分片后 Agent 数超过 16 | 保持每片最多 50 文件，按批次串行调度并记录批次数 |
