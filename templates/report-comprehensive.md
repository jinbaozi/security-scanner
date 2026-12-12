---
required:
  - COMPONENT_NAME
  - SCAN_DATE
  - SCAN_PROFILE
  - CONCLUSION
  - REPORT_STATUS
  - COVERAGE_TEXT
  - TOTAL_FINDINGS
  - CONFIRMED_FINDINGS
  - SUSPECTED_FINDINGS
  - NEEDS_HUMAN_FINDINGS
  - UNVERIFIED_FINDINGS
  - JSON_LINK
  - SECTION_PRIORITY
  - CRITICAL_COUNT
  - HIGH_COUNT
  - MEDIUM_COUNT
  - LOW_COUNT
  - INFO_COUNT
  - REJECTED_FINDINGS
  - TARGET_PATH
  - COMPONENT_VERSION
  - DURATION_SECONDS
  - TOTAL_FILES
  - SCAN_FILES
  - EXCLUDED_FILES
  - SOURCE_COUNT
  - CONFIG_COUNT
  - ELF_COUNT
  - PROFILE_LINK
  - COMPONENT_NOTE
  - SECTION_DIMENSION_STATUS
  - SECTION_DIMENSION_INDEX
  - SECTION_PREVIEW
  - TABLE_REDLINE_COVERAGE
  - TABLE_REDLINE_MANUAL
  - SECTION_MATERIALIZATION
  - AUDIT_NOTES
optional:
---

# 安全合规扫描汇总报告

[[COMPONENT_NAME]]　·　[[SCAN_DATE]]　·　`[[SCAN_PROFILE]]`

> **[[CONCLUSION]]**　`[[REPORT_STATUS]]`
>
> [[COVERAGE_TEXT]]。共 [[TOTAL_FINDINGS]] 条记录，其中已确认 [[CONFIRMED_FINDINGS]] 条、疑似 [[SUSPECTED_FINDINGS]] 条、待人工确认 [[NEEDS_HUMAN_FINDINGS]] 条、未验证 [[UNVERIFIED_FINDINGS]] 条。

[检查范围](#检查范围)　·　[专项报告](#专项报告)　·　[条款覆盖](#条款覆盖)　·　[人工事项](#人工事项)　·　[综合 JSON]([[JSON_LINK]])

## 优先处理

[[SECTION_PRIORITY]]

| 严重 | 高 | 中 | 低 | 提示 |
|---:|---:|---:|---:|---:|
| [[CRITICAL_COUNT]] | [[HIGH_COUNT]] | [[MEDIUM_COUNT]] | [[LOW_COUNT]] | [[INFO_COUNT]] |

以上数字含待复核记录。已排除的 [[REJECTED_FINDINGS]] 条和通过证据不计入总数。严重和高风险项建议人工复核。待人工确认或未验证的记录须核实后才能作为整改依据。

## 检查范围

- 目标　[[TARGET_PATH]]
- 组件版本　[[COMPONENT_VERSION]]　·　耗时（秒）　[[DURATION_SECONDS]]
- 文件共 [[TOTAL_FILES]] 个，检查 [[SCAN_FILES]] 个，排除 [[EXCLUDED_FILES]] 个。源码 [[SOURCE_COUNT]] 个，配置 [[CONFIG_COUNT]] 个，ELF [[ELF_COUNT]] 个。
- [组件档案]([[PROFILE_LINK]])　[[COMPONENT_NOTE]]

[[SECTION_DIMENSION_STATUS]]

## 专项报告

| 检查项 | 总数 | 确认 | 疑似 | 待人工 | 未验证 |
|---|---:|---:|---:|---:|---:|
[[SECTION_DIMENSION_INDEX]]

## 问题摘录

[[SECTION_PREVIEW]]

## 条款覆盖

40 条红线中，1 条由程序检查，25 条还需人工判断，14 条依靠人工核实。表中列出复核要点，原始规则说明见综合 JSON。

表中 `covered` 表示有问题记录，`no finding` 表示已查部分未发现问题。标为 `degraded` 的条款还缺检查依据，`manual` 需人工核实。其余标记说明该项在范围外或不适用。

| 条款 | 检查方式 | 最低范围 | 涉及维度 | 覆盖状态 | 依据和待办 |
|---|---|---|---|---|---|
[[TABLE_REDLINE_COVERAGE]]

## 人工事项

| 条款 | 核查内容 | 建议责任方 | 状态 |
|---|---|---|---|
[[TABLE_REDLINE_MANUAL]]

## 输入与审计

[[SECTION_MATERIALIZATION]]

[[AUDIT_NOTES]]

本报告由 AI 辅助生成，可能存在误报或遗漏。复核时请对照对应编号的证据和执行范围。
