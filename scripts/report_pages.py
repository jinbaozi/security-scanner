"""Markdown projections of the report model. Budgets count encoded bytes."""
from __future__ import annotations

import html
import re
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from scripts.config_io import DIMENSIONS
from scripts.report_model import READY_STATES, SEVERITIES

PAGE_LIMIT = 65536
INDEX_LIMIT = 32768
PREVIEW_LIMIT = 30000
SUMMARY_ITEMS = 50
DETAIL_ITEMS = 200

STATE = {
    "ready": "已执行", "pass": "已执行", "failed": "执行失败", "blocked": "已阻断",
    "partial": "部分完成", "degraded": "检查受限", "unverified": "未验证",
    "missing_profile_dimension": "未验证（缺少状态）", "skipped_by_profile": "范围外",
    "skipped_by_condition": "不适用",
}
VERDICT = {"confirmed": "已确认", "suspected": "疑似", "needs_human": "待人工确认",
           "unverified": "未验证", "rejected": "已排除"}
SEVERITY = dict(zip(SEVERITIES, ("严重", "高", "中", "低", "提示")))
COVERAGE = {"complete": "选定范围已查完", "blocked": "有检查受阻",
            "partial": "部分检查未完成", "unverified": "尚无完整检查依据"}
CONCLUSION = {"PASS": "选定范围内未发现问题", "FAIL": "存在已确认的不符合项",
              "WARN": "有警告或待复核记录", "BLOCKED": "检查受阻", "UNVERIFIED": "证据不足，无法判定"}
_ESCAPE = str.maketrans({"|": "&#124;", "`": "&#96;", "[": "&#91;", "]": "&#93;",
                         "\\": "&#92;", "\n": " ", "\r": " ", "*": "&#42;", "~": "&#126;"})


def cell(value, limit=220):
    """Display untrusted input as text, never as Markdown or an active link."""
    text = str(value) if value not in ("", None) else "未提供"
    if limit and len(text) > limit:
        text = text[:limit] + "…"
    return html.escape(text, quote=False).translate(_ESCAPE)


def filename(pattern, component, date):
    for part in (component, date):
        if not part or re.search(r'[/\\\x00-\x1f]', part) or part in (".", ".."):
            raise ValueError("invalid_output_name")
    name = pattern.removeprefix("security-reports/").format(component_name=component, date=date)
    if not name or name.startswith(".") or Path(name).name != name or "\\" in name or len(name.encode()) > 225:
        raise ValueError("invalid_output_name")
    return name


def report_names(manifest, component, date):
    dims = manifest["dimensions"]
    if set(dims) != set(DIMENSIONS):
        raise ValueError("wrong_dimension_set")
    outputs = {d: entry["output"] for d, entry in dims.items()}
    outputs["summary"] = manifest["summary"]["output"]
    outputs.update(manifest["artifacts"])
    names = {key: filename(pattern, component, date) for key, pattern in outputs.items()}
    if len(set(names.values())) != 16 or set(manifest["artifacts"]) != {"summary_json", "component_json"}:
        raise ValueError("invalid_report_set")
    return names


def _record(item):
    line = item["line"]
    location = cell(item["file"], 320) + (f" · 第 {cell(line)} 行" if line is not None else "")
    action = item.get("verification") or item.get("recheck") or "按同一检查项复查该位置，核对新证据。"
    rows = [
        f"### `{item['id']}`　{cell(item['check_item'])}",
        f"**{SEVERITY[item['severity']]} · {VERDICT[item['verdict']]}**　{location}",
        cell(item["detail"], 500),
        f"- 判定依据　{cell(item['verdict_reasoning'])}",
        f"- 证据　{cell(item['evidence'])}",
    ]
    if item.get("impact"):
        rows.append("- 影响　" + cell(item["impact"]))
    if item["redline_clause"]:
        rows.append(f"- 条款　{item['redline_clause']} · {', '.join(item['rl_ids'])}")
    rows.extend(["- 处理建议　" + cell(item["suggestion"], 350), "- 复核　" + cell(action)])
    if any("…" in row for row in rows):
        rows.append("- 文字有省略，按本条编号可在综合 JSON 中查阅全文。")
    return "\n\n".join(rows[:3]) + "\n\n" + "\n".join(rows[3:]) + "\n\n"


def detail_pages(dim, items, state, names):
    """The first chunk stays in the main report. Each later chunk is linked both ways."""
    if not items:
        if state["status"] in READY_STATES:
            return "本次检查未发现问题。", {}
        return "本项没有可列出的记录，检查范围和原因见上方说明。", {}

    chunks, used, count = [[]], 0, 0
    for item in items:
        record = _record(item)
        size = len(record.encode())
        if size > PREVIEW_LIMIT:
            record = f"### `{item['id']}`\n\n记录较长，请按编号查阅综合 JSON。\n\n"
            size = len(record.encode())
        if used + size > (PREVIEW_LIMIT if len(chunks) == 1 else PAGE_LIMIT - 4096) or count == DETAIL_ITEMS:
            chunks.append([])
            used, count = 0, 0
        chunks[-1].append(record)
        used += size
        count += 1

    main = "".join(chunks[0]).rstrip()
    if len(chunks) == 1:
        return main, {}
    pages = {}
    def leaf(i):
        return f"{Path(names[dim]).stem}-{i:04d}.md"
    for i, chunk in enumerate(chunks[1:], 1):
        links = [f"[返回专项报告](../{quote(names[dim])})", f"[综合 JSON](../{quote(names['summary_json'])})"]
        if i > 1:
            links.append(f"[上一页]({quote(leaf(i-1))})")
        if i + 1 < len(chunks):
            links.append(f"[下一页]({quote(leaf(i+1))})")
        heading = f"# {dim} · 明细 {i} / {len(chunks)-1}\n\n" + "　·　".join(links)
        pages["details/" + leaf(i)] = heading + "\n\n" + "".join(chunk)
    main = (f"本页列出 {len(chunks[0])} 条，共 {len(items)} 条。"
            f"[查看其余记录](details/{quote(leaf(1))})\n\n" + main)
    return main, pages


def dimension_values(model, dim, display_name, names):
    state = model.statuses[dim]
    items = model.by_dimension[dim]
    if model.input_state != "ready" and state["status"] in READY_STATES:
        state = {"status": "unverified", "reason": "输入未完整准备，请核对输入记录。"}
    detail, pages = detail_pages(dim, items, state, names)
    counts = Counter(i["status"] for i in items)
    verdicts = Counter(i["verdict"] for i in items)
    passes = sum(i["dimension"] == dim for i in model.passes)
    rejected = sum(i["dimension"] == dim for i in model.rejected)
    label = STATE[state["status"]]
    if state["status"] in READY_STATES and state["reason"] == "有本次检查记录。":
        checked = state.get("checked_count")
        note = f"检查了 {checked} 项。" if checked else "已执行本项检查。"
    else:
        note = f"{label}。{cell(state['reason'])}"
    return {
        "DIM_KEY": dim, "DISPLAY_NAME": display_name, "FAIL_COUNT": counts["FAIL"],
        "WARN_COUNT": counts["WARN"], "PASS_COUNT": passes, "TOTAL_COUNT": len(items),
        "SECTION_DETAIL": detail, "DEGRADATION_NOTE": note,
        "SECTION_AUDIT": (f"已确认 {verdicts['confirmed']} 条，疑似 {verdicts['suspected']} 条，"
                          f"待人工确认 {verdicts['needs_human']} 条，未验证 {verdicts['unverified']} 条。"
                          f"已排除 {rejected} 条，未计入问题总数。"),
    }, pages


def redline_tables(model, actions):
    coverage, manual = [], []
    for row in model.coverage_rows:
        key = row["clause_id"]
        wording = "（术语待定）" if row["terminology_pending"] else ""
        ids = row["finding_ids"]
        note = cell(actions.get(key) or row["manual_note"]) if row["manual_note"] else ""
        if row["automation"] == "manual":
            manual.append(f"| {key} | {note} | 项目负责人 | 待复核 |")
        reason = row["reason"]
        if ids:
            reason += " " + "、".join(ids[:3])
            if len(ids) > 3:
                reason += f" 等 {len(ids)} 条，完整编号见综合 JSON。"
        if row["automation"] == "partial":
            reason += " " + note
        mode = {"full": "自动", "partial": "部分自动", "manual": "人工"}[row["automation"]]
        dims = "、".join(row["scanner_dims"]) or "人工"
        coverage.append(f"| {key} | {mode}{wording} | {row['profile_min']} | {dims} | {row['coverage_status']} | {reason} |")
    return "\n".join(coverage), "\n".join(manual)


def summary_values(model, manifest, names, *, short=False):
    index, statuses, previews = [], [], []
    for dim, entry in manifest["dimensions"].items():
        items = model.by_dimension[dim]
        name, state = entry["display_name"], model.statuses[dim]
        labels = Counter(i["verdict"] for i in items)
        index.append(f"| [{name}]({quote(names[dim])}) | {len(items)} | {labels['confirmed']} | "
                     f"{labels['suspected']} | {labels['needs_human']} | {labels['unverified']} |")
        status = f"{name}：{STATE[state['status']]}"
        if state["status"] not in READY_STATES:
            status += "　" + cell(state["reason"], 52 if short else 150)
        statuses.append("- " + status)
        if items and not short:
            previews.append(f"### [{name}]({quote(names[dim])})\n")
            previews.extend(f"- `{i['id']}`　{cell(i['detail'], 100)}" for i in items[:SUMMARY_ITEMS])
            if len(items) > SUMMARY_ITEMS:
                previews.append(f"- 共 {len(items)} 条。本节列出前 {SUMMARY_ITEMS} 条，其他记录见专项报告。")
            previews.append("")
    priority = []
    for key in SEVERITIES:
        for item in model.issues:
            if item["severity"] == key and item["verdict"] == "confirmed":
                priority.append(f"- [{item['id']}]({quote(names[item['dimension']])})　{SEVERITY[key]}　{cell(item['detail'],90)}")
                if len(priority) >= 3:
                    break
        if len(priority) >= 3:
            break
    coverage, manual = redline_tables(model, manifest.get("review_actions", {}))
    return {
        "SECTION_DIMENSION_INDEX": "\n".join(index), "SECTION_DIMENSION_STATUS": "\n".join(statuses),
        "SECTION_PREVIEW": "\n".join(previews) or ("请从上方专项报告查看明细。" if model.issues else "本批次没有列入问题清单的记录。"),
        "SECTION_PRIORITY": "\n".join(priority) or ("请先复核待确认的记录。" if model.issues else
                           "请核对下方检查范围和人工事项。"),
        "TABLE_REDLINE_COVERAGE": coverage, "TABLE_REDLINE_MANUAL": manual,
        "COVERAGE_TEXT": COVERAGE[model.coverage_status], "CONCLUSION": CONCLUSION[model.status],
        "REPORT_STATUS": model.status, "TOTAL_FINDINGS": len(model.issues),
        **{level.upper()+"_COUNT": n for level, n in model.summary["by_severity"].items()},
        **{verdict.upper()+"_FINDINGS": n for verdict, n in model.summary["by_verdict"].items()},
    }
