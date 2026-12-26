"""Isolated deterministic & executable sandbox probes for DriftGuard AI."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from .schemas import FileSnapshot, ParsedFileDiff, ReleaseProfile, SandboxProbeResult

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9\-_]{24,}\b")),
    ("ark_api_key", re.compile(r"\bark-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[A-Za-z0-9]{4,}\b", re.I)),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("stripe_live_key", re.compile(r"\bsk_live_[A-Za-z0-9_\-]{16,}\b")),
    ("hardcoded_secret_assign", re.compile(r"""(?i)\b(?:api_?key|secret_?key|auth_?token|jwt_?secret|db_?password|client_?secret)\s*[:=]\s*['"](?!your_|changeme|example|test|dummy|<|\$)([A-Za-z0-9_\-./+=]{16,})['"]""")),
]

_DESTRUCTIVE_SQL: list[tuple[str, str, re.Pattern[str]]] = [
    ("drop_table", "Drops an entire database table irreversibly", re.compile(r"\bDROP\s+TABLE\b(?!\s+IF\s+EXISTS\s+tmp_)", re.I)),
    ("truncate_table", "Truncates all rows in a table without transactional backfill", re.compile(r"\bTRUNCATE\s+(?:TABLE\s+)?[a-zA-Z_]", re.I)),
    ("drop_column", "Drops column potentially breaking running app versions (expand-contract violated)", re.compile(r"\bALTER\s+TABLE\b[\s\S]{0,120}\bDROP\s+COLUMN\b", re.I)),
    ("delete_without_where", "DELETE statement missing WHERE clause wipes entire table", re.compile(r"\bDELETE\s+FROM\s+[a-zA-Z_][a-zA-Z0-9_.]*\s*;", re.I)),
    ("update_without_where", "UPDATE statement missing WHERE clause overwrites every row", re.compile(r"\bUPDATE\s+[a-zA-Z_][a-zA-Z0-9_.]*\s+SET\s+(?:(?!\bWHERE\b)[^;]){1,200};", re.I | re.S)),
    ("not_null_no_default", "Adds NOT NULL column without DEFAULT (breaks existing rows & rolling deploys)", re.compile(r"\bADD\s+COLUMN\b(?![^;]*\bDEFAULT\b)[^;]*\bNOT\s+NULL\b", re.I)),
    ("alter_type_narrowing", "Alters column type which can lock tables or truncate data", re.compile(r"\bALTER\s+COLUMN\b[^;]*\b(?:SET\s+DATA\s+TYPE|TYPE)\b", re.I)),
]

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def _parse_structured_doc(path: str, content: str) -> dict[str, Any] | None:
    try:
        if path.lower().endswith(".json"):
            data = json.loads(content)
            return data if isinstance(data, dict) else None
        if path.lower().endswith((".yaml", ".yml")):
            data = yaml.safe_load(content)
            return data if isinstance(data, dict) else None
    except Exception:
        return None
    return None


def probe_syntax_ast(diffs: list[ParsedFileDiff], head_files: list[FileSnapshot]) -> SandboxProbeResult:
    """Validate Python AST syntax and JSON/YAML structural integrity on modified artifacts."""
    t0 = time.perf_counter()
    errors: list[str] = []
    checked = 0
    head_map = {f.path: f.content for f in head_files}

    for f_path, content in head_map.items():
        if f_path.endswith(".py"):
            checked += 1
            try:
                ast.parse(content, filename=f_path)
            except SyntaxError as exc:
                errors.append(f"{f_path}:{exc.lineno}: {exc.msg}")
        elif f_path.endswith(".json"):
            checked += 1
            try:
                json.loads(content)
            except json.JSONDecodeError as exc:
                errors.append(f"{f_path}:{exc.lineno}: {exc.msg}")
        elif f_path.endswith((".yaml", ".yml")):
            checked += 1
            try:
                yaml.safe_load(content)
            except yaml.YAMLError as exc:
                errors.append(f"{f_path}: invalid YAML ({exc})")

    # Also check JSON/YAML/Python added hunks when full head file wasn't provided
    for d in diffs:
        if d.path in head_map or d.change_type == "deleted":
            continue
        if d.language in ("python", "json", "yaml"):
            added = "\n".join(ln.text for ln in d.added_lines)
            if d.language == "python" and added.strip():
                checked += 1
                # Detect obviously truncated markers only; partial hunks may not be standalone modules
                if any(tok in added for tok in ("<<<<<<", ">>>>>>", "=======")):
                    errors.append(f"{d.path}: unresolved merge conflict markers detected")

    dur = (time.perf_counter() - t0) * 1000
    if checked == 0:
        return SandboxProbeResult(
            probe_id="probe-syntax-ast",
            name="AST & Config Integrity",
            kind="syntax_ast",
            status="skipped",
            duration_ms=round(dur, 2),
            summary="No standalone Python/JSON/YAML snapshots available for full parse.",
        )
    if errors:
        return SandboxProbeResult(
            probe_id="probe-syntax-ast",
            name="AST & Config Integrity",
            kind="syntax_ast",
            status="fail",
            duration_ms=round(dur, 2),
            summary=f"{len(errors)} syntax/schema parse failure(s) across {checked} artifact(s).",
            details="\n".join(errors),
            metrics={"checked": checked, "errors": len(errors)},
        )
    return SandboxProbeResult(
        probe_id="probe-syntax-ast",
        name="AST & Config Integrity",
        kind="syntax_ast",
        status="pass",
        duration_ms=round(dur, 2),
        summary=f"All {checked} snapshot artifact(s) passed AST/JSON/YAML validation.",
        metrics={"checked": checked, "errors": 0},
    )


def probe_secret_scan(diffs: list[ParsedFileDiff], head_files: list[FileSnapshot]) -> SandboxProbeResult:
    """Scan added lines and modified config files for leaked credentials without echoing raw values."""
    t0 = time.perf_counter()
    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, int | None, str]] = set()

    def _scan_line(path: str, line_no: int | None, text: str) -> None:
        stripped = text.strip()
        if stripped.startswith(("#", "//", "--")):
            return
        for rule_id, pat in _SECRET_PATTERNS:
            if pat.search(text):
                key = (path, line_no, rule_id)
                if key not in seen:
                    seen.add(key)
                    hits.append({"path": path, "line": line_no, "rule": rule_id})

    for d in diffs:
        for ln in d.added_lines:
            _scan_line(d.path, ln.new_line, ln.text)
    if not diffs:
        for f in head_files:
            for idx, text in enumerate(f.content.splitlines(), start=1):
                _scan_line(f.path, idx, text)

    dur = (time.perf_counter() - t0) * 1000
    if hits:
        summary_list = ", ".join(f"{h['rule']} @ {h['path']}:{h['line']}" for h in hits[:5])
        return SandboxProbeResult(
            probe_id="probe-secrets",
            name="Credential Leak Scanner",
            kind="secret_scan",
            status="fail",
            duration_ms=round(dur, 2),
            summary=f"Detected {len(hits)} potential hardcoded credential(s) (redacted).",
            details=summary_list,
            metrics={"hit_count": len(hits), "hits": hits},
        )
    return SandboxProbeResult(
        probe_id="probe-secrets",
        name="Credential Leak Scanner",
        kind="secret_scan",
        status="pass",
        duration_ms=round(dur, 2),
        summary="Zero hardcoded credentials detected in added lines.",
        metrics={"hit_count": 0},
    )


def probe_openapi_diff(
    base_files: list[FileSnapshot],
    head_files: list[FileSnapshot],
    diffs: list[ParsedFileDiff],
) -> SandboxProbeResult:
    """Compute true backward-compatibility diff between base and head OpenAPI specs."""
    t0 = time.perf_counter()
    base_specs = {f.path: _parse_structured_doc(f.path, f.content) for f in base_files if "openapi" in f.path.lower() or "swagger" in f.path.lower()}
    head_specs = {f.path: _parse_structured_doc(f.path, f.content) for f in head_files if "openapi" in f.path.lower() or "swagger" in f.path.lower()}

    breaking: list[str] = []
    non_breaking: list[str] = []
    compared = 0

    for path, b_doc in base_specs.items():
        h_doc = head_specs.get(path)
        if not b_doc or not h_doc:
            continue
        b_paths = b_doc.get("paths") or {}
        h_paths = h_doc.get("paths") or {}
        if not isinstance(b_paths, dict) or not isinstance(h_paths, dict):
            continue
        compared += 1
        for route, b_ops in b_paths.items():
            if route not in h_paths:
                breaking.append(f"Removed endpoint path: {route}")
                continue
            h_ops = h_paths[route] or {}
            if not isinstance(b_ops, dict) or not isinstance(h_ops, dict):
                continue
            for method, b_op in b_ops.items():
                if method.lower() not in _HTTP_METHODS:
                    continue
                if method not in h_ops:
                    breaking.append(f"Removed operation: {method.upper()} {route}")
                    continue
                h_op = h_ops[method] or {}
                b_params = {(p.get("name"), p.get("in")): p for p in (b_op.get("parameters") or []) if isinstance(p, dict)}
                h_params = {(p.get("name"), p.get("in")): p for p in (h_op.get("parameters") or []) if isinstance(p, dict)}
                for pk, bp in b_params.items():
                    if pk not in h_params:
                        breaking.append(f"Removed parameter '{pk[0]}' ({pk[1]}) on {method.upper()} {route}")
                for pk, hp in h_params.items():
                    if pk not in b_params and hp.get("required"):
                        breaking.append(f"Added REQUIRED parameter '{pk[0]}' ({pk[1]}) on {method.upper()} {route}")
                # Check removed 200 response properties
                b_resp = ((b_op.get("responses") or {}).get("200") or {}).get("content", {})
                h_resp = ((h_op.get("responses") or {}).get("200") or {}).get("content", {})
                b_schema = ((b_resp.get("application/json") or {}).get("schema") or {}).get("properties") or {}
                h_schema = ((h_resp.get("application/json") or {}).get("schema") or {}).get("properties") or {}
                for prop, b_prop in b_schema.items():
                    if prop not in h_schema:
                        breaking.append(f"Removed response field '{prop}' on {method.upper()} {route}")
                    elif isinstance(b_prop, dict) and isinstance(h_schema.get(prop), dict):
                        if b_prop.get("type") and h_schema[prop].get("type") and b_prop["type"] != h_schema[prop]["type"]:
                            breaking.append(
                                f"Response field '{prop}' changed type {b_prop['type']} -> {h_schema[prop]['type']} on {method.upper()} {route}"
                            )
                # Auth downgrade check
                if b_op.get("security") and not h_op.get("security", b_op.get("security")):
                    breaking.append(f"Removed security requirement on {method.upper()} {route}")
        for route, h_ops in h_paths.items():
            if route not in b_paths:
                non_breaking.append(f"Added endpoint path: {route}")

    # Fallback: detect deleted OpenAPI paths in raw unified diff if no base/head pair
    if compared == 0:
        for d in diffs:
            if "openapi" in d.path.lower() or "swagger" in d.path.lower():
                compared += 1
                del_routes = {m.group(1) for ln in d.deleted_lines for m in [re.match(r"^\s*(/[\w\-/{}:.]+)\s*:\s*$", ln.text)] if m}
                add_routes = {m.group(1) for ln in d.added_lines for m in [re.match(r"^\s*(/[\w\-/{}:.]+)\s*:\s*$", ln.text)] if m}
                for r in sorted(del_routes - add_routes):
                    breaking.append(f"Removed endpoint path in diff: {r}")

    dur = (time.perf_counter() - t0) * 1000
    if compared == 0:
        return SandboxProbeResult(
            probe_id="probe-openapi",
            name="OpenAPI Compatibility Diff",
            kind="openapi_diff",
            status="skipped",
            duration_ms=round(dur, 2),
            summary="No OpenAPI/Swagger specification touched.",
        )
    if breaking:
        return SandboxProbeResult(
            probe_id="probe-openapi",
            name="OpenAPI Compatibility Diff",
            kind="openapi_diff",
            status="fail",
            duration_ms=round(dur, 2),
            summary=f"{len(breaking)} breaking API contract change(s) detected.",
            details="\n".join(breaking),
            metrics={"breaking": breaking, "non_breaking": non_breaking, "breaking_count": len(breaking)},
        )
    return SandboxProbeResult(
        probe_id="probe-openapi",
        name="OpenAPI Compatibility Diff",
        kind="openapi_diff",
        status="pass",
        duration_ms=round(dur, 2),
        summary=f"Backward-compatible across {compared} OpenAPI spec(s) ({len(non_breaking)} additive change(s)).",
        metrics={"breaking": [], "non_breaking": non_breaking, "breaking_count": 0},
    )


def probe_sql_safety(diffs: list[ParsedFileDiff], head_files: list[FileSnapshot]) -> SandboxProbeResult:
    """Detect destructive or lock-heavy SQL migrations without expand-contract safety."""
    t0 = time.perf_counter()
    issues: list[dict[str, str]] = []
    scanned = 0

    candidates: list[tuple[str, str]] = []
    for d in diffs:
        if d.language == "sql" or "/migration" in d.path.lower():
            candidates.append((d.path, "\n".join(ln.text for ln in d.added_lines)))
    for f in head_files:
        if f.path.endswith(".sql") and not any(c[0] == f.path for c in candidates):
            candidates.append((f.path, f.content))

    for path, sql_text in candidates:
        # Strip SQL line and block comments so commented expand-contract notes do not false-trigger
        cleaned_sql = re.sub(r"/\*[\s\S]*?\*/", " ", sql_text)
        cleaned_sql = "\n".join(re.sub(r"--.*$", "", ln) for ln in cleaned_sql.splitlines())
        if not cleaned_sql.strip():
            continue
        scanned += 1
        for rule_id, desc, pat in _DESTRUCTIVE_SQL:
            if pat.search(cleaned_sql):
                issues.append({"path": path, "rule": rule_id, "description": desc})

    dur = (time.perf_counter() - t0) * 1000
    if scanned == 0:
        return SandboxProbeResult(
            probe_id="probe-sql",
            name="SQL Migration Safety",
            kind="sql_safety",
            status="skipped",
            duration_ms=round(dur, 2),
            summary="No SQL migration statements touched.",
        )
    if issues:
        return SandboxProbeResult(
            probe_id="probe-sql",
            name="SQL Migration Safety",
            kind="sql_safety",
            status="fail",
            duration_ms=round(dur, 2),
            summary=f"{len(issues)} destructive/unsafe SQL migration hazard(s) detected.",
            details="\n".join(f"[{i['rule']}] {i['path']}: {i['description']}" for i in issues),
            metrics={"issues": issues, "issue_count": len(issues)},
        )
    return SandboxProbeResult(
        probe_id="probe-sql",
        name="SQL Migration Safety",
        kind="sql_safety",
        status="pass",
        duration_ms=round(dur, 2),
        summary=f"All {scanned} SQL migration file(s) appear additive and rollback-safe.",
        metrics={"issues": [], "issue_count": 0},
    )


def probe_sla_budget_math(
    diffs: list[ParsedFileDiff],
    head_files: list[FileSnapshot],
    profile: ReleaseProfile,
) -> SandboxProbeResult:
    """Deterministically check worst-case latency = timeout * (1 + retries) against SLA p99 budget."""
    t0 = time.perf_counter()
    added_blobs = [ln.text for d in diffs for ln in d.added_lines]
    head_blobs = [f.content for f in head_files if f.role in ("source", "config")]
    corpus = "\n".join(added_blobs) + ("\n" + "\n".join(head_blobs) if head_blobs else "")

    timeout_vals_ms: list[float] = []
    for m in re.finditer(r"""(?i)\b(?:request_?timeout|http_?timeout|timeout_?s|timeout_?sec(?:onds)?|timeout)\s*[:=]\s*(\d+(?:\.\d+)?)""", corpus):
        val = float(m.group(1))
        name = m.group(0).lower()
        ms = val if "ms" in name else (val * 1000.0 if val <= 120 else val)
        timeout_vals_ms.append(ms)
    for m in re.finditer(r"""(?i)\btimeout_?ms\s*[:=]\s*(\d+(?:\.\d+)?)""", corpus):
        timeout_vals_ms.append(float(m.group(1)))

    retries_vals: list[int] = []
    for m in re.finditer(r"""(?i)\b(?:max_?retries|retries|retry_?count|retry_?attempts)\s*[:=]\s*(\d+)""", corpus):
        retries_vals.append(int(m.group(1)))

    backoff_ms = 0.0
    for m in re.finditer(r"""(?i)\b(?:retry_?backoff|backoff_?ms|retry_?delay_?ms)\s*[:=]\s*(\d+(?:\.\d+)?)""", corpus):
        backoff_ms = max(backoff_ms, float(m.group(1)))

    dur = (time.perf_counter() - t0) * 1000
    if not timeout_vals_ms and not retries_vals:
        return SandboxProbeResult(
            probe_id="probe-sla-math",
            name="SLA Latency Budget Solver",
            kind="sla_budget_math",
            status="skipped",
            duration_ms=round(dur, 2),
            summary="No timeout or retry budget constants modified.",
        )

    eff_timeout = max(timeout_vals_ms) if timeout_vals_ms else 200.0
    eff_retries = max(retries_vals) if retries_vals else 0
    worst_case_ms = eff_timeout * (1 + eff_retries) + backoff_ms * eff_retries
    budget = float(profile.sla_p99_budget_ms)
    ratio = worst_case_ms / budget if budget > 0 else 999.0

    metrics = {
        "effective_timeout_ms": round(eff_timeout, 1),
        "max_retries": eff_retries,
        "backoff_ms": round(backoff_ms, 1),
        "worst_case_ms": round(worst_case_ms, 1),
        "sla_p99_budget_ms": round(budget, 1),
        "budget_ratio": round(ratio, 2),
    }
    if worst_case_ms > budget:
        status = "fail" if ratio >= 2.0 else "warn"
        return SandboxProbeResult(
            probe_id="probe-sla-math",
            name="SLA Latency Budget Solver",
            kind="sla_budget_math",
            status=status,
            duration_ms=round(dur, 2),
            summary=f"Worst-case latency {worst_case_ms:.0f}ms exceeds SLA p99 budget {budget:.0f}ms ({ratio:.1f}x).",
            details=f"Formula: {eff_timeout:.0f}ms × (1 + {eff_retries} retries) + {backoff_ms:.0f}ms backoff = {worst_case_ms:.0f}ms > {budget:.0f}ms.",
            metrics=metrics,
        )
    return SandboxProbeResult(
        probe_id="probe-sla-math",
        name="SLA Latency Budget Solver",
        kind="sla_budget_math",
        status="pass",
        duration_ms=round(dur, 2),
        summary=f"Worst-case latency {worst_case_ms:.0f}ms stays within SLA p99 budget {budget:.0f}ms ({ratio:.2f}x).",
        metrics=metrics,
    )


def _check_python_ast_safety(source: str, label: str) -> str | None:
    """Reject unsafe imports and dynamic execution builtins before isolated subprocess execution."""
    forbidden_roots = {
        "os", "sys", "subprocess", "socket", "urllib", "requests", "httpx", "shutil",
        "ctypes", "multiprocessing", "importlib", "builtins", "pathlib", "pickle",
        "tempfile", "glob", "io", "signal", "pty", "resource", "webbrowser", "ftplib", "smtplib",
    }
    forbidden_calls = {"__import__", "open", "eval", "exec", "compile", "globals", "locals", "vars", "getattr", "setattr", "delattr"}
    try:
        tree = ast.parse(source, filename=label)
    except SyntaxError as exc:
        return f"SYNTAX:{label}:{exc.lineno}: {exc.msg}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in forbidden_roots:
                    return f"IMPORT:{label}: blocked import '{alias.name}'"
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] in forbidden_roots:
            return f"IMPORT:{label}: blocked import from '{node.module}'"
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in forbidden_calls:
                return f"CALL:{label}: blocked builtin '{node.func.id}()'"
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("__subclasses__", "__globals__", "__builtins__", "__import__", "system", "popen"):
                return f"ATTR:{label}: blocked attribute '{node.func.attr}'"
    return None


def probe_python_contract_exec(
    head_files: list[FileSnapshot],
    contract_probe_py: str | None,
) -> SandboxProbeResult:
    """Execute attached Python contract assertions in an isolated tempdir subprocess with strict AST guards & timeout."""
    t0 = time.perf_counter()
    if os.getenv("DRIFTGUARD_DISABLE_SUBPROCESS_PROBES", "").lower() in ("1", "true", "yes"):
        return SandboxProbeResult(
            probe_id="probe-contract-exec",
            name="Isolated Contract Probe Exec",
            kind="python_contract_exec",
            status="skipped",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            summary="Subprocess Python probes disabled by host policy (DRIFTGUARD_DISABLE_SUBPROCESS_PROBES=1).",
        )
    if not contract_probe_py or not contract_probe_py.strip():
        return SandboxProbeResult(
            probe_id="probe-contract-exec",
            name="Isolated Contract Probe Exec",
            kind="python_contract_exec",
            status="skipped",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            summary="No executable Python contract probe attached.",
        )

    # Guard BOTH the probe script AND every Python head file imported by the probe
    violation = _check_python_ast_safety(contract_probe_py, "_driftguard_probe.py")
    if violation:
        status = "fail" if violation.startswith("SYNTAX:") else "warn"
        msg = violation.split(":", 1)[1]
        return SandboxProbeResult(
            probe_id="probe-contract-exec",
            name="Isolated Contract Probe Exec",
            kind="python_contract_exec",
            status=status,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            summary=f"Blocked unsafe import/call in sandbox probe ({msg})." if status == "warn" else f"Contract probe syntax error ({msg}).",
        )
    for hf in head_files:
        if hf.path.endswith(".py"):
            hv = _check_python_ast_safety(hf.content, hf.path)
            if hv:
                status = "fail" if hv.startswith("SYNTAX:") else "warn"
                return SandboxProbeResult(
                    probe_id="probe-contract-exec",
                    name="Isolated Contract Probe Exec",
                    kind="python_contract_exec",
                    status=status,
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                    summary=f"Skipped subprocess exec due to unsafe/invalid target file ({hv.split(':', 1)[1]}).",
                )

    with tempfile.TemporaryDirectory(prefix="driftguard_sbx_") as tmpdir:
        root = Path(tmpdir).resolve()
        for f in head_files:
            rel = Path(f.path.replace("\\", "/"))
            if rel.is_absolute() or ".." in rel.parts:
                continue
            target = (root / rel).resolve()
            if root not in target.parents:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(f.content, encoding="utf-8")

        probe_path = root / "_driftguard_probe.py"
        # Python -I ignores PYTHONPATH/CWD, so explicitly prepend the isolated temp root only.
        wrapped_probe = f"import sys\nsys.path.insert(0, {repr(str(root))})\n" + contract_probe_py
        probe_path.write_text(wrapped_probe, encoding="utf-8")

        clean_env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
        }
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-B", str(probe_path)],
                cwd=str(root),
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=4.0,
                check=False,
            )
            dur = (time.perf_counter() - t0) * 1000
            stdout_tail = (proc.stdout or "").strip()[-800:]
            stderr_tail = (proc.stderr or "").strip()[-800:]
            if proc.returncode == 0:
                return SandboxProbeResult(
                    probe_id="probe-contract-exec",
                    name="Isolated Contract Probe Exec",
                    kind="python_contract_exec",
                    status="pass",
                    duration_ms=round(dur, 2),
                    summary="Contract probe executed cleanly in isolated subprocess (exit 0).",
                    details=stdout_tail or "All assertions passed.",
                    metrics={"exit_code": 0},
                )
            return SandboxProbeResult(
                probe_id="probe-contract-exec",
                name="Isolated Contract Probe Exec",
                kind="python_contract_exec",
                status="fail",
                duration_ms=round(dur, 2),
                summary=f"Contract probe FAILED in isolated subprocess (exit {proc.returncode}).",
                details=(stderr_tail or stdout_tail or "Assertion failed.")[:1000],
                metrics={"exit_code": proc.returncode},
            )
        except subprocess.TimeoutExpired:
            dur = (time.perf_counter() - t0) * 1000
            return SandboxProbeResult(
                probe_id="probe-contract-exec",
                name="Isolated Contract Probe Exec",
                kind="python_contract_exec",
                status="fail",
                duration_ms=round(dur, 2),
                summary="Contract probe timed out (>4.0s) — possible infinite loop or blocking call.",
                metrics={"exit_code": -1, "timeout": True},
            )
