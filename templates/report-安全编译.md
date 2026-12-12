---
required:
  - DISPLAY_NAME
  - SUMMARY_LINK
  - JSON_LINK
  - DIM_KEY
  - COMPONENT_NAME
  - SCAN_DATE
  - SCAN_PROFILE
  - DEGRADATION_NOTE
  - TOTAL_COUNT
  - FAIL_COUNT
  - WARN_COUNT
  - PASS_COUNT
  - SECTION_AUDIT
  - SECTION_DETAIL
  - TIMESTAMP
optional:
---

# [[DISPLAY_NAME]] 详细报告

[返回汇总]([[SUMMARY_LINK]])　·　[综合 JSON]([[JSON_LINK]])　·　`[[DIM_KEY]]`

[[COMPONENT_NAME]]　·　[[SCAN_DATE]]　·　[[SCAN_PROFILE]]

> 检查内容　NX/RELRO/PIE/Canary/FORTIFY 等二进制安全编译选项

## 问题汇总

[[DEGRADATION_NOTE]]

| 待处理或复核 | 原始 FAIL | 原始 WARN | 通过证据 |
|---:|---:|---:|---:|
| [[TOTAL_COUNT]] | [[FAIL_COUNT]] | [[WARN_COUNT]] | [[PASS_COUNT]] |

## 质量审计结果

[[SECTION_AUDIT]]

## 详细发现

[[SECTION_DETAIL]]

---

记录时间　[[TIMESTAMP]]　·　按编号可在综合 JSON 中查阅完整脱敏记录。
