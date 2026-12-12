# Phase -1: 环境预检（Pre-flight Check）

> Orchestrator 在 Phase 0 之前执行。工具状态模型以 `orchestration/orchestrator.md` 为准；本文件列出预检步骤与关键词，不重复展开长表。

## 职责边界

- Phase -1：检测运行环境与外部工具可用性。
- Dependency Scanner：项目依赖、锁文件、SBOM、公开漏洞。
- 缺少 lock/SBOM → Dependency 产出 `MISSING_LOCK_FILE`；Crypto/Network 不重复产出。

## 工具状态关键词

预检必须识别并记录：`available`、`missing`、`broken`、`invocation_error`、`parse_error`、`confirmed_unavailable`、`user_approved_degraded`。

`invocation_error/parse_error 不得静默降级`。任何 `degraded` 必须含 `unavailable_proof` 或 `user_approval_ref`（对应 `user_approved_degraded`）。

## 工具清单

| 用途 | 要求与边界 |
|------|------|
| 预检、目录清单、计划、报告与核验 | Python 3.10+ 标准库。无需外部 `grep`、`find`、`file`、`stat`、`jq` 或网络 |
| 旧版配置 | 不符合 JSON 子集的 YAML 需 PyYAML。缺少时返回 5，保留转换提示 |
| ELF | `checksec`。确认不可用后才可按规则使用 `readelf`、`objdump` |
| RPM | `rpm2cpio` 和 `cpio` 用于解包，`rpm` 用于核验 |
| SRPM | 另需 `rpmbuild`，构建脚本可能要求 `patch`、`tar` |

## 执行步骤

1. 按 `orchestration/router.md` 核对授权。预检用 `pi_preflight.py`，保留旧版 Pi 路径。按客户端声明检查命令执行、目标和规则读取、独立报告写入权限。不能启动脚本时，客户端记录阻断原因。不具备子会话能力的客户端按维度串行。
2. 检查 `pi-preflight.json` 的 `status` 与 `errors`。预检验证配置、模板、资源和工具参数表。预检通过只代表可以开始，不代表外部工具已经实测。
3. 仅核对选定范围和实际输入用到的工具。可用标准库 `shutil.which` 定位命令。需要核实可用性时按工具规范执行带超时的版本或帮助查询。记录实测版本与可用性，禁止从命令名称推断结果。
4. 如果缺少专项工具，写明受影响的检查项、证据和可用替代方式，其他检查继续。无可用替代方案时标记 `blocked` 或 `unverified`。禁止在检查期间联网、安装软件或请求提权。
5. SRPM 的 `%prep` 必须获得用户授权（`--allow-prep`），宿主须确认输入只读、断网、非特权隔离（`--isolated-prep`）。仅传入参数无法建立隔离。缺一项则停止这一步，注明缺口。保留 `--allow-builddep` 旧参数，禁止同进程提权执行 `dnf builddep`。需要安装依赖时另行授权，在扫描环境外准备。
6. 旧式 YAML 缺少 PyYAML 时，在已具备 PyYAML 的维护环境用 `yaml.safe_load` 读入，再以 `json.dumps` 转成 UTF-8 JSON，保留原路径。条款映射只转换其配置代码块，不得改动规范正文。

## 终端摘要

```text
Phase -1: 环境预检 PASS status=ready|degraded missing_tools=N degraded_items=N
```

## 降级记录

任何 `degraded` 必须含 `unavailable_proof` 或 `user_approval_ref`。只有 `confirmed_unavailable` 或 `user_approved_degraded` 才能降级。参数错误和解析失败不得记为工具缺失。
