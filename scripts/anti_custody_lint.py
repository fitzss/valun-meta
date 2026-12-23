"""Check local source, copy and runtime dependencies without printing secret values."""
import ast
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TREES = ("daemon", "adapters", "cli", "sdk", "tests", "scripts")
FILES = ("README.md", "pyproject.toml", "package.json")
BANNED = set("fastapi flask django starlette aiohttp uvicorn express fastify koa axios requests httpx".split())
MODULE = "|".join(sorted(BANNED))
RULES = {
    "prohibited dependency": re.compile(
        rf"""(?:\b(?:from|import|require|__import__|import_module)\s*\(?\s*['"]?|\binstall\s+)"""
        rf"""(?:{MODULE})(?=[.'"/\s<>=~)]|$)|["'](?:{MODULE})['"]\s*:""", re.I),
    "prohibited wording": re.compile(
        r"\b(?:risk[-\s]+free\s+yield|fdic[-\s]+insured|staking\s+pool|protocol\s+tvl|"
        r"algorithmic\s+stablecoin|guaranteed\s+profit)s?\b", re.I),
    "pooled custody": re.compile(
        r"(?:custody|custodial|pooled)[\s_-]*(?:pool|fund|deposit|balance|wallet)s?(?![a-z])", re.I),
    "possible production secret": re.compile(
        r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|"
        r"\b(?:[sr]k_live_[\w-]{12,}|sk-(?:proj-)?[\w-]{20,}|gh[pousr]_\w{20,}|github_pat_\w{20,}|"
        r"AKIA[A-Z0-9]{16}|xox[baprs]-[\w-]{16,})\b|"
        r"""(?:private[_-]?key|secret|seed|mnemonic|password|api[_-]?key|access[_-]?token)"""
        r"""(?:_hex|_bytes)?['"]?\s*[:=]\s*(?:b?['"][^'"\r\n]{12,}['"]|[\w+/=-]{24,})""", re.I),
}


def check(path, source):
    if path.name == "package.json":
        pkg = json.loads(source)
        for key in ("dependencies", "optionalDependencies", "peerDependencies"):
            if pkg.get(key, {}) != {}:
                yield f"external {key} are forbidden"
    if path.name == "pyproject.toml":
        project = tomllib.loads(source)["project"]
        if project.get("dependencies") != ["valun-core==1.2.1"] or "dependencies" in project.get("dynamic", []):
            yield "runtime dependencies must contain only valun-core==1.2.1"
    if path.suffix == ".py":
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                names = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            if any(name.partition(".")[0].lower() in BANNED for name in names):
                yield f"line {node.lineno} prohibited Python import"
    for rule, pattern in RULES.items():
        for match in pattern.finditer(source):
            line = source.count("\n", 0, match.start()) + 1
            yield f"line {line} {rule}"


def lint(root):
    paths = [root / name for name in FILES]
    for name in TREES:
        folder = root / name
        if not folder.is_dir() or folder.is_symlink() or folder.is_junction():
            yield f"{name} missing source directory or unexpected link"
            continue
        for directory, children, files in folder.walk():
            for child in children.copy():
                sub = directory / child
                if child == "__pycache__" or sub.is_junction():
                    children.remove(child)
                    if sub.is_junction():
                        yield f"{sub.relative_to(root)} unexpected junction"
            paths.extend(directory / f for f in files if not f.endswith((".pyc", ".pyo")))
    for path in sorted(paths):
        rel = path.relative_to(root)
        if path.is_symlink() or path.is_junction() or path.suffix.lower() in {".key", ".p12", ".pfx"}:
            yield f"{rel} unexpected link or key file"
            continue
        try:
            for problem in check(path, path.read_text(encoding="utf-8-sig")):
                yield f"{rel} {problem}"
        except (OSError, ValueError, SyntaxError, KeyError, TypeError, AttributeError) as exc:
            yield f"{rel} could not validate ({type(exc).__name__})"


if __name__ == "__main__":
    problems = list(lint(ROOT))
    if problems:
        print("FAIL", *problems, sep="\n", file=sys.stderr)
        sys.exit(1)
    print("PASS anti-custody lint")
