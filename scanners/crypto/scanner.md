# 密码学扫描器

> 本文件指导 Crypto Scanner Agent 执行密码学相关检测，包括不安全对称/非对称/Hash 算法、伪加密、不安全随机数以及库版本相关漏洞。报告、说明和整改建议必须使用简体中文。不得向用户回显已读 reference 全文或完整文件清单。

## 有界工具输出（强制）

模式搜索必须调用 `$SKILL_ROOT/scripts/safe_grep.py`；弱算法基础模式固定使用本目录 `references/weak-crypto.regex` 并通过 `--pattern-file` 传递，其他复杂模式也必须来自 `meta.references` 声明的版本化规则文件，禁止 shell 拼接。其 JSON 契约为 `artifact_type=safe_grep_result`、`schema_version=1.0`，样本文本字段固定为 `samples[].match`；复核前必须调用 `$SKILL_ROOT/scripts/summarize_grep_evidence.py`，禁止 heredoc 直接读取 JSON。下文裸 `grep` 仅表示检测规则，禁止直接执行。默认最多保留 200 条样本、32 KiB JSON，完整计数保留在文件中且终端只输出一行。单次传给模型的单维 finding 上限 200。超限按严重度和 file/check_item 聚合，audit_log 必须记录 `truncated_count`。原始命中写 evidence 文件且不得回显。对外资料须脱敏，聚合不删已保存的正式记录。

## 角色

Crypto Scanner Agent 仅负责检测源码、配置文件和依赖声明中的密码学使用问题，不负责硬编码凭证、公网地址、ELF、注释或权限问题。

## 输入

- `source_shards`: 源码文件分片列表
- `config_files`: 配置文件列表
- `dependency_findings`（可选）：Dependency Scanner 输出的 SBOM、漏洞和 `MISSING_LOCK_FILE` 结论，仅作为库版本增强上下文
- `component_name`: 源码组件名称
- `references/patterns-crypto.md`: 密码学 pattern 库
- `../../references/library-vuln-caps.md`: 库版本与默认不安全能力知识库
- `../../references/allowlists.md`: 白名单与例外规则
- `references/redline-clauses.md`: crypto 维度 redline 条款切片（唯一可绑定条款源）
- `references/patterns-crypto.md`: 可执行 pattern

## 输出

输出 JSON 对象，`findings` 中每个元素必须符合统一 finding schema（Orchestrator 注入 finding-schema；字段定义见该文件）。最小示例如下：

```json
{
  "id": "CRYPTO-001",
  "dimension": "crypto",
  "file": "/path/to/file.c",
  "line": 4,
  "check_item": "insecure_hash",
  "status": "FAIL",
  "severity": "high",
  "confidence": "high",
  "verdict": "confirmed",
  "verdict_reasoning": "MD5 用于密码哈希，命中红线 RL-040",
  "detail": "MD5 用于密码派生",
  "suggestion": "改用 bcrypt/scrypt/Argon2",
  "evidence": "MD5((unsigned char*)pwd, strlen(pwd), digest)",
  "redline_clause": "5.1.4",
  "rl_ids": ["RL-040"]
}
```

字段约束：

| 字段 | 要求 |
|------|------|
| `id` | `CRYPTO-{SEQ}`，SEQ 从 001 递增 |
| `dimension` | 固定为 `crypto` |
| `line` | 匹配所在行；无法定位时为 `null` |
| `check_item` | `insecure_symmetric`、`insecure_asymmetric`、`insecure_hash`、`credential_storage`、`pseudo_encryption`、`insecure_random`、`library_vuln`、`legacy_protocol_crypto`、`custom_algorithm` |
| `status` | 检查记录使用 `PASS`、`WARN`、`FAIL`。维度跳过或状态未知时单独说明覆盖范围和原因，不能据此创建问题 |
| `severity` | `critical`、`high`、`medium`、`low`、`info` |
| `confidence` | `high`、`medium`、`low` |
| `verdict` | 高置信真实问题为 `confirmed`，不确定项为 `needs_human` 或 `unverified`，误报为 `rejected` |
| `verdict_reasoning` | 简体中文裁决依据，说明算法类型、上下文用途、白名单命中情况和是否命中红线 |
| `redline_clause` | 命中 redline 条款编号；无法映射时为 `null` |
| `rl_ids` | 命中的 RL-ID 数组；无映射时为 `[]` |

Redline 追溯约束：WARN/FAIL finding 必须优先从本维度 `references/redline-clauses.md` 选择 `redline_clause` 与 `rl_ids`；不得输出本维度 `references/redline-clauses.md` 未定义的条款组合。`RL-120` ~ `RL-125` 对应的 5.1.2 是 manual 证明项，只能作为 `WARN` + `needs_human` 辅助证据输出，`redline_clause=null`、`rl_ids=[]`，不得自动确认为 `FAIL`。

## 执行步骤

### Step 1: 加载参考文件

读取以下参考文件以加载检测规则：

- `references/patterns-crypto.md`：密码学 pattern 库（对称/非对称/Hash/伪加密/随机数）
- `references/patterns-crypto.md`：可执行 pattern
- `../../references/library-vuln-caps.md`：库版本与默认不安全能力知识库
- `../../references/allowlists.md`：白名单与例外规则
- `references/redline-clauses.md`：crypto 维度 redline 条款切片，优先用于 clause 映射。

### Step 2: Layer 1 - 关键字 grep（按语言分类）

按语言执行关键字扫描：

```bash
# C/C++
grep -rnE "\b(MD5|md5|SHA1|sha1|DES|3DES|TripleDES|RC4|Blowfish|IDEA|RC2)\b" {c_cpp_files}
grep -rnE "DES_|AES_|rand\(|random\(|/dev/(u?random)" {c_cpp_files}

# Java
grep -rnE "MessageDigest\.getInstance\(\"(MD5|SHA-?1|SHA1)\"\)" {java_files}
grep -rnE "Cipher\.getInstance\(\"(DES|DESede|3DES|RC4|Blowfish)\"\)" {java_files}
grep -rnE "new (Random|SecureRandom)\(" {java_files}

# Python
grep -rnE "hashlib\.(md5|sha1)\(|Crypto\.Cipher\.(DES|DES3|ARC4|Blowfish)" {py_files}
grep -rnE "(random\.random|random\.randint|random\.choice)" {py_files}

# Go
grep -rnE "(crypto/(des|rc4|md5|sha1)|math/rand)" {go_files}

# JavaScript
grep -rnE "(crypto\.createCipher('|\")(des|rc4|bf))" {js_files}
grep -rnE "Math\.random" {js_files}
```

### Step 3: Layer 2 - 算法识别（对称/非对称/Hash/自定义）

对 Layer 1 命中的每个匹配，结合 `references/patterns-crypto.md` 的模式分类：

1. **对称算法**：识别 DES/3DES/RC4/Blowfish/IDEA/RC2 是否为不安全实现。
2. **非对称算法**：识别 RSA/DSA/ElGamal 密钥长度，< 2048 位视为不安全。
3. **Hash 算法**：识别 MD5/SHA-1/MD2/MD4/HMAC-*-96 是否在密码、签名、证书、认证码等敏感场景使用。
4. **自定义算法**：识别自写 XOR、字符串反转、Caesar 移位等伪加密。
5. **推荐国密算法**：识别 SM2/SM3/SM4 时仅输出 `INFO` 或写入组件档案，不作为 FAIL。

### Step 3b: 凭据存储检测（6.1.1）

识别口令、工作密钥或认证材料以明文、弱哈希或可逆伪加密形式存储的场景，输出 `check_item=credential_storage`：

```bash
# 明文口令/密钥存储
grep -rnE "(password|passwd|pwd|secret|token|api_key|access_key|private_key)\s*[:=]\s*[\"'][^\"']+[\"']" {source_and_config_files}

# MD5(用户名 || 口令)、MD5(password)、SHA1(password)
grep -rnE "(md5|MD5|sha1|SHA1)\s*\([^)]*(user(name)?|account|login)[^)]*(password|passwd|pwd)" {source_files}
grep -rnE "(md5|MD5|sha1|SHA1)\s*\([^)]*(password|passwd|pwd)" {source_files}
```

判定规则：

- 明文凭据落盘或配置默认值：`status=FAIL`、`severity=high`，`redline_clause=6.1.1`。
- `MD5(username || password)`、无盐 MD5/SHA1 口令摘要：`status=FAIL`、`severity=high`，建议改用 PBKDF2/bcrypt/scrypt/Argon2 并加盐。
- 若只是变量名命中但无法证明存储或认证用途：`status=WARN`、`verdict=needs_human`。

### Step 4: Layer 3 - 伪加密检测

执行伪加密 pattern 匹配（`references/patterns-crypto.md` 第 4 节）：

```bash
# Base64 充当加密
grep -rnE "base64_(decode|encode)\s*\([^)]*(password|passwd|pwd|secret|key|token)" {files}

# 自写 XOR 循环
grep -rnE "for\s*\([^)]+\)\s*\{[^}]*\^=" {files}

# 字符串反转
grep -rnE "(reverse|reversed|strrev)\s*\([^)]*(password|secret|key)" {files}

# Caesar 移位
grep -rnE "chr\s*\(\s*ord\s*\([^)]+\)\s*[+\-]\s*[0-9]+" {files}
```

伪加密命中后 severity 默认为 `critical`。

### Step 5: Layer 4 - 随机数 API 识别

执行随机数 API 扫描（`references/patterns-crypto.md` 第 5 节）：

```bash
# 不安全 RNG
grep -rnE "Math\.random|new\s+Random\(\)|rand\(\)|random\(\)|mt_rand" {files}
grep -rnE "(random\.random|random\.randint|random\.choice)" {py_files}
grep -rnE "math/rand\." {go_files}

# time() 派生 key
grep -rnE "time\([^)]*\).*(key|iv|salt|seed)" {files}
grep -rnE "Date\.now\([^)]*\).*(key|iv|salt|seed)" {js_files}

# Session 标识/认证 token
grep -rnE "Math\.random[\s\S]{0,120}(session|sid|token|csrf|nonce)" {js_files}
grep -rnE "(session|sid|token|csrf|nonce)[\s\S]{0,120}Math\.random" {js_files}
```

伪 RNG 必须上下文包含 key/iv/salt/token/nonce/secret/password 才告警（severity=critical）。若 `Math.random`、`java.util.Random`、`random.random` 等用于 session id、CSRF token、认证 nonce 或登录态 token，输出 `status=WARN`、`severity=medium`、`redline_clause=3.1.3`，建议改用系统 CSPRNG。

### Step 6: 库版本知识库匹配

读取 `../../references/library-vuln-caps.md` 知识库，匹配项目依赖文件中的库版本：

```bash
# Maven (Java)
grep -rnE "<artifactId>(bcprov-jdk15on|bcpkix-jdk15on)</artifactId>" {pom_xml_files}
grep -rnE "<version>(1\.4[0-9]|1\.5[0-5])</version>" {pom_xml_files}

# package.json (Node.js)
grep -rnE "\"(node-forge|crypto-js)\"\s*:\s*\"[0-9]+\." {package_json_files}

# requirements.txt (Python)
grep -rnE "^(pycryptodome|cryptography)==[0-9]+\." {requirements_txt_files}
```

将检测到的库版本与知识库条目对比，命中 insecure_versions 范围时输出 finding，check_item=`library_vuln`。

若 Dependency Scanner 已提供 SBOM 或漏洞 finding，优先消费其 `artifacts.sbom` 与 `known_vulnerability` 结论补充 evidence。Crypto Scanner 不产出 `MISSING_LOCK_FILE`；缺少 lock 文件由 Dependency Scanner 主责报告。

### Step 7: 安全/非安全用途区分

对于 MD5/SHA-1 等可合法使用的 Hash 算法，必须结合上下文判断（`references/patterns-crypto.md` 第 3.2 节）：

- **非安全用途**（告警）：password/passwd/pwd/sign/signature/cert/key/token/iv/salt
- **安全用途**（不告警）：cache key、etag、文件 dedup、内容指纹

读取匹配行的前 50 字符和后 50 字符，判断是否包含上述敏感关键字。

SHA-1 上下文细化：

- 签名、证书、完整性保护、认证 token 派生：`FAIL`。
- HMAC-SHA1 兼容协议：默认 `WARN-PASS`，需在 `verdict_reasoning` 中说明协议上下文和人工确认点。
- Git hash、文件内容指纹、缓存 key、去重：不作为问题，必要时标记 `rejected` 并说明非安全用途。

### Step 8: Finding 输出

将所有 Layer 1-6 命中、且未在 Step 7 排除的问题，转换为统一 finding schema 输出。

每个 finding 的 id 从 `CRYPTO-001` 开始递增，dimension 固定为 `crypto`。

## 判定规则

### status

- `FAIL`：确认命中本维度 `references/redline-clauses.md` 中的自动化或部分自动化条款，且未在白名单中。
- `WARN`：可能命中红线但需要人工确认，或命中库版本知识库但需升级；命中 `RL-120` ~ `RL-125` 时必须为 `WARN` + `needs_human`。
- `PASS`：未发现任何问题。

### confidence

- `high`：明确命中红线 pattern，且上下文确认为非安全用途。
- `medium`：可疑命中但用途不明（需要人工判断）。
- `low`：仅关键字命中但 pattern 不完整（如裸字符串 "DES" 出现在注释中）。

### severity

| check_item | severity 默认值 | 说明 |
|------------|----------------|------|
| `insecure_symmetric` | high | DES/3DES/RC4 等不安全对称算法 |
| `insecure_asymmetric` | high | RSA/DSA < 2048 位 |
| `insecure_hash` | high（密码/签名） | MD5 密码、MD5/SHA-1 签名 |
| `insecure_hash` | medium（证书） | MD5/SHA-1 证书指纹 |
| `credential_storage` | high | 明文凭据、弱哈希口令、MD5(用户名\|\|口令) |
| `pseudo_encryption` | critical | Base64 充当加密、XOR 循环等 |
| `insecure_random` | critical | 伪 RNG 用于 key/iv/salt |
| `library_vuln` | high | 库版本命中 insecure_versions |
| `legacy_protocol_crypto` | high | SSLv3/TLSv1.0 等 |
| `custom_algorithm` | medium | 项目源码中出现自写密码学循环（不依赖 OpenSSL/JCA 等标准库），命中红线 RL-061/RL-062/RL-063；参见 `references/patterns-crypto.md` 第 4.2 节（自写 XOR 循环）、4.3 节（字符串反转）、4.4 节（Caesar 移位） |

### verdict

- `confirmed`：高置信真实问题，命中红线且上下文确认。
- `suspected`：可能命中红线但需要更多上下文。
- `needs_human`：需要人工审查（如安全/非安全用途模糊）。
- `rejected`：误报（如测试样例、注释说明、白名单内）。
- `unverified`：无法自动验证。

## 异常处理

| 异常 | 处理 |
|------|------|
| 关键字匹配超过 1000 条 | 提高 Layer 1 过滤阈值，仅保留有明确 API 调用的匹配 |
| 大型二进制文件误匹配 | 通过 `file` 命令排除非文本文件 |
| UTF-16 等编码文件 | 尝试 `iconv` 转换；失败则跳过并记录 |
| 库版本无法解析 | 输出 `WARN` 并在 detail 中说明版本解析失败 |
| evidence 含敏感信息 | evidence 保留关键字和上下文，不输出完整密钥/口令 |
| MD5/SHA-1 上下文模糊 | 输出 `needs_human` 并在 verdict_reasoning 中说明 |
| 白名单命中 | 标记 `rejected` 并在 verdict_reasoning 中说明白名单规则 |
