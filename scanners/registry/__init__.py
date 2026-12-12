"""Discover metadata without loading every scanner prompt."""
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from scanners.registry.schema import MetaSchema, validate_meta


@dataclass
class Scanner:
    meta: MetaSchema
    scanner_md_path: Path

    @cached_property
    def prompt(self) -> str:
        return self.scanner_md_path.read_text(encoding="utf-8")


def discover_scanners(root: Path = Path("scanners")) -> dict[str, Scanner]:
    """Discover all valid scanners under root/<dim>/{scanner.md,meta.yaml}."""
    if not root.exists():
        return {}

    skill_root = root.resolve().parent
    scanners: dict[str, Scanner] = {}
    for dim_dir in sorted(root.iterdir()):
        if not dim_dir.is_dir():
            continue
        if dim_dir.name == "registry":
            continue

        scanner_md = dim_dir / "scanner.md"
        meta_yaml = dim_dir / "meta.yaml"
        has_scanner_md = scanner_md.exists()
        has_meta_yaml = meta_yaml.exists()
        if not has_scanner_md and not has_meta_yaml:
            continue
        if not has_scanner_md:
            raise ValueError(
                f"scanner.md missing in {dim_dir} (meta.yaml exists but no prompt)"
            )
        if not has_meta_yaml:
            raise ValueError(
                f"meta.yaml missing in {dim_dir} (scanner.md exists but no metadata)"
            )

        meta = validate_meta(meta_yaml)
        for reference in meta.references:
            reference_path = (dim_dir / reference.path).resolve()
            if not reference_path.is_relative_to(skill_root):
                raise ValueError(
                    f"declared reference escapes skill root: {reference.path} in {meta_yaml}"
                )
            scope_root = skill_root / "references" if reference.scope == "shared" else dim_dir.resolve()
            if not reference_path.is_relative_to(scope_root):
                raise ValueError(f"declared reference outside {reference.scope} scope in {meta_yaml}")
            if not reference_path.is_file():
                raise ValueError(
                    f"declared reference not found: {reference.path} in {meta_yaml}"
                )
        if meta.id in scanners:
            raise ValueError(f"duplicate scanner id {meta.id!r}")

        scanners[meta.id] = Scanner(
            meta=meta,
            scanner_md_path=scanner_md,
        )

    return scanners
