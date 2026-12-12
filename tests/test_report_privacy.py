"""Only synthetic strings are used in these redaction examples."""
import copy
import json

import pytest

from scripts.report_privacy import MASK, has_text, sanitize


def test_secret_evidence_is_independent_of_matching_syntax():
    values = [{
        "id": "SECRET-01", "dimension": "secret", "status": "FAIL", "verdict": "confirmed",
        "file": "/home/example/src/a.ini", "line": 7, "rl_ids": ["RL-160"],
        "redline_clause": "4.1.1", "evidence": "opaque-private-example",
        "detail": "文本包含 opaque-private-example", "samples": [{"match": "sample-private-example"}],
    }, {
        "id": "URL-02", "dimension": "url", "evidence": "https://example.org",
    }]
    raw = copy.deepcopy(values)
    safe = sanitize(values)
    assert raw == values
    assert safe[0]["evidence"] == MASK
    assert safe[0]["file"] == "~/src/a.ini"
    for key in ("id", "line", "status", "dimension", "verdict", "rl_ids", "redline_clause"):
        assert safe[0][key] == raw[0][key]
    assert "private-example" not in json.dumps(safe)
    assert safe[1] == raw[1]
    assert sanitize(safe) == safe
    safe[0]["rl_ids"].clear()
    assert raw == values


@pytest.mark.parametrize("evidence", ["", " ", "-", "N/A", "null", "none", "无", "未知", "未提供", "未验证", None])
def test_missing_evidence_is_not_replaced_with_proof(evidence):
    record = sanitize({"dimension": "secret", "evidence": evidence})
    assert record["evidence"] == evidence
    assert not has_text(record["evidence"])


def test_invalid_evidence_stays_invalid_after_masking():
    record = sanitize({"dimension": "secret", "evidence": {"body": "private-example"}})
    assert not isinstance(record["evidence"], str)
    assert "private-example" not in str(record)


def test_unrelated_business_data_and_statuses_are_preserved():
    raw = {
        "key": "package", "max_tokens": 16000, "secret_count": 3, "token_budget": 1000,
        "statuses": {"secret": "ready", "elf": {"status": "ready", "checked_count": 3}},
        "by_dimension": {"secret": 3},
        "packages": ["lib=openssl@3.0.0", "CVE-2025-12345", "https://users/keep-me"],
        "message": "密码学合规，TLS1.3，192.0.2.22:443，文件位置 src/main.c:30",
        "summary": {"description": "用户未提供信息", "requires_root": False},
    }
    assert sanitize(raw) == raw


def test_structured_values_and_environment_entries():
    raw = [
        {"DB_PASSWORD": "synthetic", "apiKey": "synthetic", "cookie": "synthetic"},
        {"secret": "synthetic", "clientSecret": "synthetic", "token": "synthetic"},
        {"phone": "synthetic", "id_number": "synthetic", "access_token": "synthetic"},
        {"name": "SERVICE_TOKEN", "value": "synthetic"}, {"secret": ["synthetic"]},
        {"authorization": "synthetic", "private_key": "synthetic"},
    ]
    safe = sanitize(raw)
    assert "synthetic" not in str(safe)
    assert safe[3]["name"] == "SERVICE_TOKEN"


@pytest.mark.parametrize("text", [
    "DB_PASSWORD='synthetic 23'; ok=1", 'password: "synthetic, escaped \\" quote"',
    "access_token=synthetic", "api_key: synthetic", "口令为synthetic。", "密码：synthetic",
    "Authorization: Bearer synthetic", "Authorization: Basic synthetic",
    "Proxy-Authorization: Digest username=synthetic, response=synthetic",
    "Cookie: name=synthetic; other=synthetic", "Bearer synthetic",
    "-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic\n-----END PGP PRIVATE KEY BLOCK-----",
    "ghp_syntheticABCDEFGHIJKLMN", "sk-proj-syntheticABCDEFGHIJKLMN", "eyJabc.synthetic.def",
    "联系电话: synthetic", "手机号：synthetic", "身份证号=synthetic",
])
def test_text_credentials(text):
    safe = sanitize(text)
    assert MASK in safe and "synthetic" not in safe
    assert sanitize(safe) == safe


def test_url_credentials_are_removed_and_address_is_reusable():
    url = "https://alice:synthetic@host.example:9443/path?api_key=synthetic&sig=synthetic&lang=zh"
    assert sanitize(url) == f"https://{MASK}@host.example:9443/path?api_key={MASK}&sig={MASK}&lang=zh"
    assert sanitize("owner+test@site.example") == MASK + "@site.example"


def test_linux_macos_and_windows_home_locations():
    raw = ["/home/alice/a/1", "/Users/张三/docs", r"C:\Users\Example User\src\mod.py"]
    assert sanitize(raw) == ["~/a/1", "~/docs", r"~\src\mod.py"]
    assert sanitize({"/home/alice/a": "data"}) == {"~/a": "data"}
    with pytest.raises(ValueError, match="duplicate_redacted_key"):
        sanitize({"/home/alice/a": 1, "/home/bob/a": 2})
