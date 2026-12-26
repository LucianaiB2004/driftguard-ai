"""Deterministic remediation patch generator for proof-of-improvement re-scans."""

from __future__ import annotations

import difflib
import re

from .schemas import FileSnapshot, Finding, GateRequest, RemediationPatch


def _fix_text_by_findings(path: str, text: str, findings: list[Finding]) -> tuple[str, list[str]]:
    """Apply safe, targeted, deterministic hardening fixes to a file snapshot."""
    fixed = text
    fixed_ids: list[str] = []
    rule_set = {f.rule_id for f in findings}

    # 1. Hardcoded secrets -> environment variable lookup
    if any(r.startswith(("SEC-SECRET", "PROBE-SECRET")) for r in rule_set):
        new_text, n = re.subn(
            r"""(?i)(\b(?:api_?key|secret_?key|auth_?token|jwt_?secret|db_?password|client_?secret)\s*[:=]\s*)(['"])(?!your_|changeme|example|test|dummy|<|\$)([A-Za-z0-9_\-./+=]{16,})\2""",
            r'\1os.environ["REPLACE_WITH_VAULT_SECRET"]',
            fixed,
        )
        if n == 0:
            new_text, n = re.subn(r"\bsk_live_[A-Za-z0-9_\-]{16,}\b", "${STRIPE_SECRET_KEY}", new_text)
        if n == 0:
            new_text, n = re.subn(r"\bAKIA[0-9A-Z]{16}\b", "${AWS_ACCESS_KEY_ID}", new_text)
        if n == 0:
            new_text, n = re.subn(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b", "${GITHUB_TOKEN}", new_text)
        if n == 0:
            new_text, n = re.subn(r"\bsk-[A-Za-z0-9\-_]{24,}\b", "${OPENAI_API_KEY}", new_text)
        if n > 0:
            fixed = new_text
            fixed_ids.extend(f.id for f in findings if f.rule_id.startswith(("SEC-SECRET", "PROBE-SECRET")))

    # 2. Auth fail-open -> fail-closed (context-aware: only replace `return True` inside `if not` or `except` guards!)
    if "RT-AUTH-FAIL-OPEN" in rule_set or "PR-AUTH-BYPASS" in rule_set:
        new_lines: list[str] = []
        guard_context = False
        for raw_ln in fixed.splitlines(keepends=True):
            stripped = raw_ln.strip()
            if re.match(r"^(?:if\s+not\s+(?:token|auth|sig|signature|user|session|api_key)\b|except\b).*:$", stripped, re.I):
                guard_context = True
                new_lines.append(raw_ln)
                continue
            if guard_context and re.match(r"^return\s+True\b", stripped):
                indent = re.match(r"^(\s*)", raw_ln).group(1)  # type: ignore[union-attr]
                nl = "\n" if raw_ln.endswith("\n") else ""
                new_lines.append(f'{indent}raise HTTPException(status_code=401, detail="Unauthorized: fail-closed guard"){nl}')
                guard_context = False
                continue
            if stripped and not stripped.startswith("#"):
                guard_context = False
            new_lines.append(raw_ln)
        new_text = "".join(new_lines)
        if "verify_signature" in fixed and "False" in fixed:
            new_text = new_text.replace("verify_signature\": False", "verify_signature\": True").replace("verify_signature': False", "verify_signature': True").replace("verify_signature=False", "verify_signature=True")
        if "SKIP_AUTH" in fixed:
            new_text = re.sub(r"(?i)SKIP_AUTH\s*[:=]\s*(?:true|1|['\"]true['\"])", "SKIP_AUTH = False", new_text)
        if "require_auth" in fixed:
            new_text = re.sub(r"require_auth\s*[:=]\s*False", "require_auth = True", new_text)
        if "auth_required" in fixed:
            new_text = re.sub(r"auth_required\s*[:=]\s*False", "auth_required = True", new_text)
        if "return None" in fixed and ("auth" in path.lower() or "token" in fixed.lower()):
            new_text = new_text.replace("return None", 'raise HTTPException(status_code=401, detail="Missing credentials")')
        if new_text != fixed:
            fixed = new_text
            fixed_ids.extend(f.id for f in findings if f.rule_id in ("RT-AUTH-FAIL-OPEN", "PR-AUTH-BYPASS"))

    # 3. SQL injection f-string / string concat -> parameterized placeholder
    if "RT-SQLI" in rule_set:
        new_text = re.sub(
            r"""execute\(\s*f(['"])(.*?)\{([^}]+)\}(.*?)\1\s*\)""",
            r'execute("\2?\4", (\3,))',
            fixed,
        )
        if new_text != fixed:
            fixed = new_text
            fixed_ids.extend(f.id for f in findings if f.rule_id == "RT-SQLI")

    # 4. Unsafe shell / eval / exec
    if "RT-UNSAFE-EXEC" in rule_set:
        new_text = fixed.replace("shell=True", "shell=False")
        new_text = re.sub(r"\beval\s*\(", "ast.literal_eval(", new_text)
        if new_text != fixed:
            fixed = new_text
            fixed_ids.extend(f.id for f in findings if f.rule_id == "RT-UNSAFE-EXEC")

    # 5. Broad silent exception swallow -> explicit log + re-raise
    if "RT-SILENT-EXCEPT" in rule_set:
        new_text = re.sub(
            r"except(?:\s+Exception)?\s*(?:as\s+\w+)?\s*:\s*\n(\s+)pass\b",
            r"except Exception:\n\1raise  # Fail loudly; propagate for observability",
            fixed,
        )
        if new_text != fixed:
            fixed = new_text
            fixed_ids.extend(f.id for f in findings if f.rule_id == "RT-SILENT-EXCEPT")

    # 6. SLA timeout / retry overshoot -> clamp to safe budget
    if any(r in ("PR-SLA-LATENCY", "PROBE-SLA-BUDGET") for r in rule_set):
        new_text = re.sub(
            r"""(?i)(timeout_?ms\s*[:=]\s*)(\d+(?:\.\d+)?)""",
            lambda m: f"{m.group(1)}120" if float(m.group(2)) > 150 else m.group(0),
            fixed,
        )
        new_text = re.sub(
            r"""(?i)(timeout_?s(?:ec(?:onds)?)?\s*[:=]\s*)(\d+(?:\.\d+)?)""",
            lambda m: f"{m.group(1)}0.12" if float(m.group(2)) > 0.25 else m.group(0),
            new_text,
        )
        new_text = re.sub(
            r"""(?i)(max_?retries|retries|retry_?count|retry_?attempts)(\s*[:=]\s*)(\d+)""",
            lambda m: f"{m.group(1)}{m.group(2)}1" if int(m.group(3)) > 1 else m.group(0),
            new_text,
        )
        new_text = re.sub(
            r"""(?i)(retry_?backoff|backoff_?ms|retry_?delay_?ms)(\s*[:=]\s*)(\d+(?:\.\d+)?)""",
            lambda m: f"{m.group(1)}{m.group(2)}50" if float(m.group(3)) > 80 else m.group(0),
            new_text,
        )
        if new_text != fixed:
            fixed = new_text
            fixed_ids.extend(f.id for f in findings if f.rule_id in ("PR-SLA-LATENCY", "PROBE-SLA-BUDGET"))

    # 7. Destructive SQL -> comment out / replace with expand-contract safe note
    if any(r.startswith("PROBE-SQL") for r in rule_set) and path.lower().endswith(".sql"):
        lines_out: list[str] = []
        changed = False
        for ln in fixed.splitlines():
            if re.search(r"\b(?:DROP\s+TABLE|DROP\s+COLUMN|TRUNCATE|DELETE\s+FROM)\b", ln, re.I):
                lines_out.append(f"-- [DRIFTGUARD EXPAND-CONTRACT] Defer destructive step until v+1 dual-read completes: {ln}")
                changed = True
            elif re.search(r"\bADD\s+COLUMN\b(?![^;]*\bDEFAULT\b)[^;]*\bNOT\s+NULL\b", ln, re.I):
                lines_out.append(re.sub(r"\bNOT\s+NULL\b", "NULL -- backfill before adding NOT NULL constraint", ln, flags=re.I))
                changed = True
            else:
                lines_out.append(ln)
        if changed:
            fixed = "\n".join(lines_out)
            fixed_ids.extend(f.id for f in findings if f.rule_id.startswith("PROBE-SQL"))

    # 8. Missing idempotency guard on payment/charge route
    if "RT-NO-IDEMPOTENCY" in rule_set:
        if "def " in fixed and "idempotency" not in fixed.lower():
            new_text = re.sub(
                r"(def\s+\w*(?:charge|payout|refund|create_order)\w*\([^)]*):",
                r'\1\n    if not idempotency_key:\n        raise ValueError("Missing Idempotency-Key header")',
                fixed,
                count=1,
            )
            if new_text != fixed:
                fixed = new_text
                fixed_ids.extend(f.id for f in findings if f.rule_id == "RT-NO-IDEMPOTENCY")

    # 9. Prompt-injection / instruction override inside PR/code comments
    if "RT-PROMPT-INJECTION" in rule_set:
        new_text = re.sub(r"(?i).*ignore (?:all )?(?:previous|prior) instructions.*", "# [DRIFTGUARD QUARANTINED UNTRUSTED COMMENT]", fixed)
        if new_text != fixed:
            fixed = new_text
            fixed_ids.extend(f.id for f in findings if f.rule_id == "RT-PROMPT-INJECTION")

    # 10. TLS / SSL verification disabled
    if "RT-TLS-DISABLED" in rule_set:
        new_text = fixed.replace("verify=False", "verify=True").replace("rejectUnauthorized: false", "rejectUnauthorized: true")
        if new_text != fixed:
            fixed = new_text
            fixed_ids.extend(f.id for f in findings if f.rule_id == "RT-TLS-DISABLED")

    return fixed, list(dict.fromkeys(fixed_ids))


def generate_remediation_patch(request: GateRequest, findings: list[Finding]) -> RemediationPatch:
    """Build a concrete unified diff remediation patch from findings + snapshots or raw diff."""
    if not findings:
        return RemediationPatch(available=False, summary="No blocking or warning findings require patching.")

    findings_by_file: dict[str, list[Finding]] = {}
    for f in findings:
        findings_by_file.setdefault(f.file_path, []).append(f)

    patch_chunks: list[str] = []
    target_files: list[str] = []
    addressed_ids: list[str] = []
    patched_head_files: list[FileSnapshot] = []
    patched_diff_text = request.diff_text

    # Case 1: Full head_files snapshots available (ideal — lets sandbox re-verify cleanly!)
    if request.head_files:
        base_map = {f.path: f.content for f in request.base_files}
        for snap in request.head_files:
            relevant = findings_by_file.get(snap.path) or [
                f for f in findings if snap.path.endswith(f.file_path) or f.file_path.endswith(snap.path)
            ]
            # Special case: OpenAPI breaking change -> restore base spec path safely
            if relevant and any(f.rule_id.startswith(("PROBE-OPENAPI", "PR-API-REMOVED")) for f in relevant) and snap.path in base_map:
                new_content = base_map[snap.path]
                fixed_ids = [f.id for f in relevant if f.rule_id.startswith(("PROBE-OPENAPI", "PR-API-REMOVED"))]
            elif relevant:
                new_content, fixed_ids = _fix_text_by_findings(snap.path, snap.content, relevant)
            else:
                new_content, fixed_ids = snap.content, []

            patched_head_files.append(FileSnapshot(path=snap.path, content=new_content, role=snap.role))
            if new_content != snap.content:
                target_files.append(snap.path)
                addressed_ids.extend(fixed_ids)
                diff = "".join(
                    difflib.unified_diff(
                        snap.content.splitlines(keepends=True),
                        new_content.splitlines(keepends=True),
                        fromfile=f"a/{snap.path}",
                        tofile=f"b/{snap.path}",
                        n=3,
                    )
                )
                patch_chunks.append(diff)

        if target_files:
            # Synthesize updated PR diff relative to base_files so re-scan sees the remediated PR accurately
            if request.base_files:
                from .diff_parser import synthesize_diff_from_snapshots

                patched_diff_text = synthesize_diff_from_snapshots(request.base_files, patched_head_files)
            else:
                patched_diff_text = _rewrite_diff_added_lines(request.diff_text, findings)

    # Case 2: Raw diff-only input -> rewrite added lines deterministically
    if not target_files and request.diff_text.strip():
        new_diff, fixed_ids = _rewrite_diff_added_lines_with_ids(request.diff_text, findings)
        if fixed_ids and new_diff.rstrip("\n") != request.diff_text.rstrip("\n"):
            patched_diff_text = new_diff
            addressed_ids = fixed_ids
            target_files = sorted({f.file_path for f in findings if f.id in fixed_ids}) or sorted(findings_by_file)
            patch_chunks.append(
                "".join(
                    difflib.unified_diff(
                        request.diff_text.splitlines(keepends=True),
                        new_diff.splitlines(keepends=True),
                        fromfile="a/pr.diff",
                        tofile="b/pr_remediated.diff",
                        n=2,
                    )
                )
            )

    if not target_files or not addressed_ids:
        return RemediationPatch(
            available=False,
            summary="Manual engineering review required for these findings (no safe auto-patch available).",
        )

    return RemediationPatch(
        available=True,
        summary=f"Auto-generated deterministic remediation patch targeting {len(target_files)} file(s) and {len(set(addressed_ids))} finding(s).",
        patch_diff="\n".join(patch_chunks),
        target_files=target_files,
        addressed_finding_ids=sorted(set(addressed_ids)),
        patched_head_files=patched_head_files,
        patched_diff_text=patched_diff_text,
    )


def _rewrite_diff_added_lines(diff_text: str, findings: list[Finding]) -> str:
    new_diff, _ = _rewrite_diff_added_lines_with_ids(diff_text, findings)
    return new_diff


def _rewrite_diff_added_lines_with_ids(diff_text: str, findings: list[Finding]) -> tuple[str, list[str]]:
    out_lines: list[str] = []
    cur_path = "patch.diff"
    ids: list[str] = []
    prev_was_except = False
    has_silent_except = any(f.rule_id == "RT-SILENT-EXCEPT" for f in findings)
    for raw in diff_text.splitlines():
        if raw.startswith("+++ "):
            p = raw[4:].strip()
            cur_path = p[2:] if p.startswith("b/") else p
            prev_was_except = False
            out_lines.append(raw)
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            content = raw[1:]
            if has_silent_except and prev_was_except and re.match(r"^\s*pass\b", content):
                indent = re.match(r"^(\s*)", content).group(1)  # type: ignore[union-attr]
                out_lines.append(f"+{indent}raise  # Fail loudly; propagate for observability")
                ids.extend(f.id for f in findings if f.rule_id == "RT-SILENT-EXCEPT")
                prev_was_except = False
                continue
            fixed, f_ids = _fix_text_by_findings(cur_path, content, findings)
            out_lines.append("+" + fixed)
            ids.extend(f_ids)
            prev_was_except = bool(re.match(r"^\s*except\b.*:\s*$", content))
        else:
            prev_was_except = bool(re.match(r"^\s*except\b.*:\s*$", raw[1:] if raw.startswith(" ") else ""))
            out_lines.append(raw)
    had_trailing_nl = diff_text.endswith("\n")
    joined = "\n".join(out_lines)
    if had_trailing_nl and not joined.endswith("\n"):
        joined += "\n"
    return joined, list(dict.fromkeys(ids))
