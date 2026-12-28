"""Core scanner for .env files, source references, and leaked secret patterns."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Set

IGNORE_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", ".next", "__pycache__"}
CODE_EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go"}

ENV_REF_PATTERNS = (
    re.compile(r"""os\.getenv\(\s*['"]([A-Z][A-Z0-9_]+)['"]"""),
    re.compile(r"""os\.environ\.get\(\s*['"]([A-Z][A-Z0-9_]+)['"]"""),
    re.compile(r"""os\.environ\[\s*['"]([A-Z][A-Z0-9_]+)['"]\s*\]"""),
    re.compile(r"""process\.env\.([A-Z][A-Z0-9_]+)"""),
    re.compile(r"""import\.meta\.env\.([A-Z][A-Z0-9_]+)"""),
)

SECRET_PATTERNS = (
    ("OpenAI API Key", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)


def parse_env_file(path: Path) -> Dict[str, str]:
    """Parse key=value pairs from a .env file."""
    entries: Dict[str, str] = {}
    if not path.exists():
        return entries
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        key, val = line.split("=", 1)
        entries[key.strip()] = val.strip().strip('"').strip("'")
    return entries


def scan_code_references(root: Path) -> Set[str]:
    """Collect environment variable names referenced across source files."""
    refs: Set[str] = set()
    for path in root.rglob("*"):
        if any(part in IGNORE_DIRS for part in path.parts):
            continue
        if not path.is_file() or path.suffix not in CODE_EXTENSIONS:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for pat in ENV_REF_PATTERNS:
            refs.update(pat.findall(text))
    return refs


def scan_secret_leaks(root: Path, example_file: Path | None = None) -> List[Dict[str, str]]:
    """Detect high-confidence secret token patterns in code and .env.example."""
    leaks: List[Dict[str, str]] = []
    targets: List[Path] = []
    if example_file and example_file.exists():
        targets.append(example_file)
    for path in root.rglob("*"):
        if any(part in IGNORE_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix in CODE_EXTENSIONS:
            targets.append(path)

    for target in targets:
        text = target.read_text(encoding="utf-8", errors="ignore")
        for idx, line in enumerate(text.splitlines(), start=1):
            for label, pat in SECRET_PATTERNS:
                if pat.search(line):
                    leaks.append(
                        {"file": str(target), "line": str(idx), "type": label}
                    )
    return leaks


def run_audit(root: Path, env_name: str = ".env", example_name: str = ".env.example") -> Dict[str, object]:
    env_path = root / env_name
    example_path = root / example_name

    env_vars = parse_env_file(env_path)
    example_vars = parse_env_file(example_path)
    code_refs = scan_code_references(root)
    leaks = scan_secret_leaks(root, example_path)

    missing_in_env = sorted((set(example_vars) | code_refs) - set(env_vars))
    undocumented_in_example = sorted((set(env_vars) | code_refs) - set(example_vars))

    return {
        "env_count": len(env_vars),
        "example_count": len(example_vars),
        "code_ref_count": len(code_refs),
        "missing_in_env": missing_in_env,
        "undocumented_in_example": undocumented_in_example,
        "secret_leaks": leaks,
    }
