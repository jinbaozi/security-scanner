"""Create a redacted JSON-compatible copy before generating reports or diagnostics."""
from __future__ import annotations

import re

MASK = "[已遮盖]"
# Field names may also be environment variables, e.g. DB_PASSWORD. Bare "key"
# is deliberately excluded because it can identify a package, table or rule.
_LABEL = (
    r"pass(?:word|wd|phrase|code)|pwd|secret(?:[_-]?(?:access[_-]?)?key)?|"
    r"(?:api|private|access|signing)[_-]?key(?:[_-]?id)?|client[_-]?secret|"
    r"(?:access|refresh|auth|api|session|id)?[_-]?token|session[_-]?id|"
    r"authorization|cookie|口令|密码|密钥|令牌|私钥|phone|mobile|id[_-]?(?:number|card)|手机号|联系电话|身份证号?"
)
_SENSITIVE = re.compile(rf"(?<![a-z0-9])(?:{_LABEL})$", re.I)
_QUOTED = r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"""
_ASSIGN = re.compile(
    rf"""(?P<field>(?<![a-z0-9])(?:{_LABEL})["']?[ \t]*(?:[:：=]|为)[ \t]*)"""
    rf"""(?P<value>{_QUOTED}|[^\s&,;，；。}}]+)""", re.I
)
_HEADER = re.compile(
    rf"""(?P<field>(?<![a-z0-9])(?:authorization|(?:set-)?cookie)["']?[ \t]*[:=][ \t]*)"""
    rf"""(?P<value>{_QUOTED}|[^\r\n]+)""", re.I
)
_AUTH = re.compile(r"\b(Bearer|Basic)[ \t]+[a-z0-9+/_.~=-]+", re.I)
_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.I | re.S
)
_USERINFO = re.compile(r"""(//)[^\s/?#<>"']+@(?=[^\s/?#])""")
_QUERY = re.compile(
    r"""([?&#](?:key|auth|sig|(?:x-(?:amz|goog)-)?(?:signature|credential))=)[^&#\s"']+""", re.I
)
_HOME = re.compile(
    r"""(?<![a-z0-9_/\\])(?:[a-z]:[/\\]+|[/\\])(?:home|users)[/\\]+"""
    r"""[^/\\\s'"<>:,，；。]+(?:[ ][^/\\\r\n'"<>:,，；。=]+(?=[/\\]))?""", re.I
)
_EMAIL = re.compile(r"(?<![\w.+%-])[\w.+%-]+@(?=[a-z0-9.-]+\.[a-z]{2,}\b)", re.I | re.A)
_TOKEN = re.compile(
    r"(?<![a-zA-Z0-9])(?:(?:gh[pousr]_|github_pat_|sk-|xox[baprs]-|glpat-)[\w-]{10,}"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[\w-]{30,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)", re.A
)
_RAW = {"evidence", "raw", "raw_evidence", "match", "snippet", "excerpt", "raw_line", "value"}


def has_text(value: object) -> bool:
    """Empty evidence must remain empty after redaction."""
    return isinstance(value, str) and value.strip().lower() not in (
        "", "-", "n/a", "none", "null", "无", "未知", "未提供", "未验证"
    )


def _mask_assignment(match: re.Match) -> str:
    value = match["value"]
    quote = value[0] if value[0] in "\"'" and value.endswith(value[0]) else ""
    return match["field"] + quote + MASK + quote


def _scrub(text: str) -> str:
    if "-----" in text:
        text = _PEM.sub(MASK, text)
    if "@" in text:
        text = _USERINFO.sub(r"\1" + MASK + "@", text)
        text = _EMAIL.sub(MASK + "@", text)
    if "?" in text and "=" in text:
        text = _QUERY.sub(r"\1" + MASK, text)
    lower = text.lower()
    if "home" in lower or "users" in lower:
        text = _HOME.sub("~", text)
    if "bearer" in lower or "basic" in lower:
        text = _AUTH.sub(r"\1 " + MASK, text)
    if "authorization" in lower or "cookie" in lower:
        text = _HEADER.sub(_mask_assignment, text)
    if "=" in text or "：" in text or "为" in text or text.count(":") != text.count("://"):
        text = _ASSIGN.sub(_mask_assignment, text)
    if ("sk-" in text or "gh" in text or "xox" in text or "glpat-" in text
            or "eyJ" in text or "AKIA" in text or "ASIA" in text or "AIza" in text):
        text = _TOKEN.sub(MASK, text)
    return text


def sanitize(value):
    """Keep IDs and locations, with no in-place edits or cache shared between runs."""
    strings: dict[str, str] = {}
    fields: dict[str, tuple[str, bool, bool]] = {}

    def text(item: str) -> str:
        if item in strings:
            return strings[item]
        clean = _scrub(item)
        if len(item) <= 512 and len(strings) < 4096:
            strings[item] = clean
        return clean

    def visit(item, secret=False):
        if isinstance(item, str):
            return text(item)
        if isinstance(item, list):
            return [visit(child, secret) for child in item]
        if not isinstance(item, dict):
            return item
        secret = secret or item.get("dimension") == "secret"
        name = item.get("name")
        named_secret = isinstance(name, str) and _SENSITIVE.search(name)
        evidence = item.get("evidence") if secret else None
        repeat = evidence if has_text(evidence) and len(evidence) >= 4 else None
        result = {}
        for key, child in item.items():
            if not isinstance(key, str):
                result[key] = visit(child, secret)
                continue
            entry = fields.get(key)
            if entry is None:
                entry = text(key), bool(_SENSITIVE.search(key)), key.lower() in _RAW
                if len(fields) < 512:
                    fields[key] = entry
            clean_key, private, raw = entry
            if clean_key in result:
                raise ValueError("duplicate_redacted_key")
            # 'secret' is also a dimension ID used in indexes, counts and statuses.
            if key == "secret" and (isinstance(child, (dict, int)) or child in (
                    "pass", "ready", "skipped", "degraded", "blocked", "failed",
                    "unverified", "partial", "missing_profile_dimension",
                    "skipped_by_profile", "skipped_by_condition", "not_applicable")):
                result[key] = visit(child, True)
            elif secret and key == "evidence":
                # Reject invalid evidence types downstream without exposing their contents.
                result[key] = (MASK if has_text(child) else child) if isinstance(child, str) else None
            elif (secret and raw) or (named_secret and key == "value") or private:
                result[clean_key] = MASK if child is not None and child != "" else child
            elif isinstance(child, str):
                if repeat and key in ("detail", "suggestion", "verdict_reasoning", "message"):
                    child = child.replace(repeat, MASK)
                result[clean_key] = text(child)
            else:
                result[clean_key] = visit(child, secret)
        return result

    try:
        return visit(value)
    finally:
        strings.clear()
        fields.clear()
