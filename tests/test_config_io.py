"""Configuration parity, legacy imports and the no-site-packages runtime contract."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from scanners.registry import discover_scanners
from scanners.registry.schema import validate_meta
from scripts.config_io import DIMENSIONS, PROFILES, load_config, load_redlines, parse_config

ROOT = Path(__file__).resolve().parents[1]
MAPPING = ROOT / "references/redline-mapping.md"
META = ROOT / "scanners/crypto/meta.yaml"


def _hash(value):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def test_preserve_42d5770_metadata_except_host_model():
    metadata = {p.parent.name: load_config(p) for p in (ROOT / "scanners").glob("*/meta.yaml")}
    assert _hash(metadata) == "8ff86135e33ead7334bac62c2697780311e94dc50d2122dcf243fc14dbea25cb"
    scanners = discover_scanners(ROOT / "scanners")
    assert all(scanner.meta.session.model is None for scanner in scanners.values())
    assert all("prompt" not in vars(scanner) for scanner in scanners.values())
    assert scanners["elf"].prompt
    assert sum("prompt" in vars(scanner) for scanner in scanners.values()) == 1


def test_preserve_42d5770_normative_text_rules_mapping_and_pending_ids():
    references = ROOT / "references"
    clauses = load_redlines(MAPPING)
    assert _hash(clauses) == "943cc5d57826181133944708809359a0e308e9f34bee7f9274d7f5c28d931369"
    assert {c["clause_id"] for c in clauses if c.get("terminology_pending")} == {
        "1.1.1", "4.1.1", "4.1.2", "6.1.2", "6.1.3", "8.1.1",
    }
    original = (references / "redline-spec.md").read_text(encoding="utf-8")
    assert hashlib.sha256(original.encode()).hexdigest() == (
        "141d1ea71db0599ff0ae83cf34659eb828131fbe0b556fcc704d56d279e904c3"
    )
    rules = (references / "red-line-rules.md").read_text(encoding="utf-8")
    tables = "\n".join(line for line in rules.splitlines() if line.lstrip().startswith("|"))
    assert hashlib.sha256(tables.encode()).hexdigest() == (
        "9c59ef23f63b92c9eb69c97240cdc32d9205fc0c4e6a6b79eb3a67215e385145"
    )


def test_profile_and_report_contract():
    manifest = load_config(ROOT / "templates/report-manifest.yaml")
    assert set(manifest["dimensions"]) == set(DIMENSIONS) == PROFILES["redline-full"]
    assert PROFILES["redline-p0"] == set(DIMENSIONS[:10])
    assert PROFILES["redline-binary"] == {"elf", "fileleak", "permission", "dependency"}
    assert manifest["artifacts"] == {
        "summary_json": "security-reports/security-scan-report-{component_name}-{date}.json",
        "component_json": "security-reports/component-info-summary-{component_name}-{date}.json",
    }


def test_bundled_configuration_without_site_packages(tmp_path):
    script = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from scanners.registry import discover_scanners
from scripts.config_io import load_config, load_redlines, MissingYAML
root = Path(sys.argv[1])
assert len(discover_scanners(root / "scanners")) == 13
assert len(load_config(root / "templates/report-manifest.yaml")["dimensions"]) == 13
assert len(load_redlines(root / "references/redline-mapping.md")) == 40
assert "yaml" not in sys.modules and "pydantic" not in sys.modules
try:
    discover_scanners(Path.cwd())
except MissingYAML as error:
    assert "PyYAML" in str(error) and "json.dumps" in str(error)
else:
    raise AssertionError("legacy YAML cannot be decoded without PyYAML")
"""
    dim = tmp_path / "external"
    dim.mkdir()
    (dim / "meta.yaml").write_text("id: external\n", encoding="utf-8")
    (dim / "scanner.md").touch()
    subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script, str(ROOT)],
                   cwd=tmp_path, check=True)


@pytest.mark.parametrize("text", [
    "", "null", "[]", "missing: [x", '{"id": 1, "id": 2}', "id: 1\nid: 2\n",
])
def test_bad_config(text):
    with pytest.raises(ValueError):
        parse_config(text)


def test_legacy_decimal_strings_ignore_extra_fields(tmp_path):
    path = tmp_path / "meta.yaml"
    data = load_config(META)
    data["session"].update(max_tokens="14000", debug=True)
    data["failure"].update(max_retries="02", ignore_errors=True)
    data["consumes"][0]["token_budget"] = "8000"
    data["reported_failure"] = False
    path.write_text(json.dumps(data), encoding="utf-8")
    assert validate_meta(path) == validate_meta(META)


@pytest.mark.parametrize("section,key,value", [
    ("failure", "max_retries", True), ("failure", "max_retries", 3),
    ("failure", "max_retries", -1), ("failure", "max_retries", 1.0),
    ("failure", "on_failure", "ignore"), ("session", "max_tokens", 0),
    ("session", "model", False), ("session", "references_token_budget", -1),
    ("consumes", "token_budget", "1e3"), ("consumes", "severity_filter", ["urgent"]),
    ("consumes", "dim", []), ("references", "scope", "missing"),
    ("references", "path", None),
])
def test_reject_invalid_meta_values(tmp_path, section, key, value):
    data = load_config(META)
    entry = data[section]
    (entry[0] if isinstance(entry, list) else entry)[key] = value
    path = tmp_path / "meta.yaml"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match=key):
        validate_meta(path)


@pytest.mark.parametrize("key,value", [
    ("clause_id", "1.1.2"), ("rl_ids", ["RL-300"]), ("scanner_dims", ["unknown"]),
    ("automation", "manual"), ("profile_min", ["unknown"]), ("terminology_pending", 1),
    ("manual_note", ""),
])
def test_reject_invalid_clause(tmp_path, key, value):
    data = load_redlines(MAPPING)
    data[0][key] = value
    path = tmp_path / "mapping.md"
    path.write_text("```yaml\n" + json.dumps({"redline_mapping": data}) + "\n```", encoding="utf-8")
    with pytest.raises(ValueError, match=key if key != "automation" else "scanner_dims"):
        load_redlines(path)


def test_reader_checklist_matches_all_clauses_needing_review():
    actions = load_config(ROOT / "templates/report-manifest.yaml")["review_actions"]
    assert actions.keys() == {row["clause_id"] for row in load_redlines(MAPPING)
                              if row["automation"] != "full"}
    assert all(isinstance(text, str) and text.strip() for text in actions.values())
