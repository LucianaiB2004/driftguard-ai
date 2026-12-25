"""Real AST / import / route / table / policy blast-radius dependency graph (cycle-safe)."""

from __future__ import annotations

import ast
import re
from collections import deque
from pathlib import Path

from .schemas import BlastRadiusReport, FileSnapshot, GraphEdge, GraphNode, ParsedFileDiff

_JS_IMPORT_RE = re.compile(r"""(?:import\s+.*?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""")
_ROUTE_RE = re.compile(
    r"""(?:@(?:app|router|bp|api)\.(?:get|post|put|patch|delete|route)\s*\(\s*['"]([^'"]+)['"])"""
    r"""|(?:(?:app|router)\.(?:get|post|put|patch|delete)\s*\(\s*['"]([^'"]+)['"])"""
    r"""|(?:^\s*(/[\w\-/{}:.]+)\s*:\s*$)""",
    re.MULTILINE,
)
_SQL_TABLE_RE = re.compile(
    r"""\b(?:FROM|JOIN|INTO|UPDATE|ALTER\s+TABLE|DROP\s+TABLE|CREATE\s+TABLE|TRUNCATE(?:\s+TABLE)?)\s+[`"']?([a-zA-Z_][a-zA-Z0-9_.]*)[`"']?""",
    re.IGNORECASE,
)
_POLICY_REF_RE = re.compile(r"\b(sla|pricing|billing|auth|oauth|jwt|rbac|rate.?limit|retention|gdpr|soc2|webhook|payout|checkout|subscription)\b", re.IGNORECASE)
_SQL_NOISE = {"select", "where", "set", "values", "exists", "if", "not", "only", "table", "index", "cascade", "restrict", "null"}


def _module_key(path: str) -> str:
    clean = path.replace("\\", "/")
    if clean.endswith(".py"):
        clean = clean[:-3]
    elif any(clean.endswith(ext) for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs")):
        clean = clean.rsplit(".", 1)[0]
    if clean.endswith("/__init__"):
        clean = clean[: -len("/__init__")]
    return clean.replace("/", ".")


def extract_imports(path: str, content: str) -> list[str]:
    imports: list[str] = []
    if path.endswith(".py"):
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.append(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    base = node.module or ""
                    if node.level > 0:
                        parent_parts = Path(path.replace("\\", "/")).parts[:-1]
                        up = max(0, node.level - 1)
                        prefix = ".".join(parent_parts[: len(parent_parts) - up]) if up < len(parent_parts) else ""
                        full = f"{prefix}.{base}".strip(".") if prefix else base
                        if full:
                            imports.append(full)
                    elif base:
                        imports.append(base)
        except SyntaxError:
            for m in re.finditer(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.,\s]+))", content, re.MULTILINE):
                target = m.group(1) or m.group(2)
                for part in target.split(","):
                    name = part.strip().split(" ")[0]
                    if name:
                        imports.append(name)
    elif path.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        for m in _JS_IMPORT_RE.finditer(content):
            imports.append(m.group(1))
    return list(dict.fromkeys(imports))


def extract_endpoints(content: str) -> list[str]:
    hits: list[str] = []
    for m in _ROUTE_RE.finditer(content):
        ep = next((g for g in m.groups() if g), None)
        if ep and ep.startswith("/") and not ep.startswith("//") and len(ep) <= 100:
            hits.append(ep)
    return list(dict.fromkeys(hits))


def extract_sql_tables(content: str) -> list[str]:
    tables: list[str] = []
    # Filter out Python import statements (`from pkg.mod import ...`) so they are never misclassified as SQL tables
    filtered_lines = [
        ln for ln in content.splitlines()
        if not re.match(r"^\s*from\s+[\w.]+\s+import\b", ln)
    ]
    cleaned = "\n".join(filtered_lines)
    for m in _SQL_TABLE_RE.finditer(cleaned):
        tbl = m.group(1).lower()
        if tbl not in _SQL_NOISE and len(tbl) >= 2 and not tbl.startswith(("src.", "app.", "pkg.")):
            tables.append(tbl)
    return list(dict.fromkeys(tables))


def _resolve_import_target(imp: str, source_path: str, known_paths: set[str], mod_to_path: dict[str, str]) -> str | None:
    if imp in mod_to_path:
        return mod_to_path[imp]
    # Try matching suffix module path (e.g. `payments.service` matches `src/payments/service.py`)
    dotted = imp.replace("/", ".").lstrip(".")
    for mod, p in mod_to_path.items():
        if mod == dotted or mod.endswith("." + dotted) or dotted.endswith("." + mod):
            return p
    # Relative JS/TS import
    if imp.startswith("."):
        parent = Path(source_path.replace("\\", "/")).parent
        candidate_base = (parent / imp).as_posix()
        for suffix in ("", ".ts", ".tsx", ".js", ".jsx", "/index.ts", "/index.js"):
            cand = candidate_base + suffix
            if cand in known_paths:
                return cand
    return None


def build_blast_radius(
    diffs: list[ParsedFileDiff],
    context_files: list[FileSnapshot],
    policy_docs: list[FileSnapshot],
) -> BlastRadiusReport:
    """Build a directed dependency graph and traverse callers via cycle-safe BFS."""
    changed_set = {d.path.replace("\\", "/") for d in diffs}
    file_map: dict[str, str] = {}
    for f in context_files:
        file_map[f.path.replace("\\", "/")] = f.content
    for d in diffs:
        p = d.path.replace("\\", "/")
        if p not in file_map:
            # Reconstruct touched text from diff lines so graph works even without snapshots
            file_map[p] = "\n".join(ln.text for h in d.hunks for ln in h.lines)

    known_paths = set(file_map) | changed_set
    mod_to_path = {_module_key(p): p for p in known_paths if p.endswith((".py", ".ts", ".tsx", ".js", ".jsx", ".mjs"))}

    # Reverse adjacency: target -> callers
    reverse_deps: dict[str, set[str]] = {}
    forward_edges: list[GraphEdge] = []
    file_endpoints: dict[str, list[str]] = {}
    file_tables: dict[str, list[str]] = {}
    cycles_detected = 0

    for path, content in sorted(file_map.items()):
        for imp in extract_imports(path, content):
            tgt = _resolve_import_target(imp, path, known_paths, mod_to_path)
            if tgt and tgt != path:
                reverse_deps.setdefault(tgt, set()).add(path)
                forward_edges.append(GraphEdge(source=f"file:{path}", target=f"file:{tgt}", relation="imports"))
        eps = extract_endpoints(content)
        if eps:
            file_endpoints[path] = eps
        tbls = extract_sql_tables(content)
        if tbls:
            file_tables[path] = tbls

    # Detect cycles in import graph using simple DFS coloring (white=0, gray=1, black=2)
    adj: dict[str, list[str]] = {}
    for e in forward_edges:
        s, t = e.source[5:], e.target[5:]
        adj.setdefault(s, []).append(t)
    color: dict[str, int] = {}

    def _dfs(node: str) -> None:
        nonlocal cycles_detected
        color[node] = 1
        for nxt in adj.get(node, []):
            c = color.get(nxt, 0)
            if c == 1:
                cycles_detected += 1
            elif c == 0:
                _dfs(nxt)
        color[node] = 2

    for n in sorted(known_paths):
        if color.get(n, 0) == 0:
            _dfs(n)

    # BFS from changed files through reverse callers
    hops: dict[str, int] = {}
    queue: deque[tuple[str, int]] = deque()
    for p in sorted(changed_set):
        hops[p] = 0
        queue.append((p, 0))
    while queue:
        cur, depth = queue.popleft()
        if depth >= 4:
            continue
        for caller in sorted(reverse_deps.get(cur, set())):
            if caller not in hops:
                hops[caller] = depth + 1
                queue.append((caller, depth + 1))

    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []
    affected_endpoints: list[str] = []
    affected_tables: list[str] = []
    affected_policies: list[str] = []

    def _risk_for_hop(p: str, hop: int) -> str:
        low = p.lower()
        if any(k in low for k in ("auth", "payment", "billing", "security", "migration", "checkout", "payout")):
            return "critical" if hop == 0 else "high"
        if hop == 0:
            return "high" if any(k in low for k in ("api", "route", "schema", "openapi", "sla")) else "medium"
        return "medium" if hop == 1 else "low"

    for p, hop in sorted(hops.items()):
        kind = "changed_file" if hop == 0 else "caller_file"
        label = Path(p).name if len(p) > 26 else p
        nodes[f"file:{p}"] = GraphNode(
            id=f"file:{p}",
            label=label,
            kind=kind,  # type: ignore[arg-type]
            risk_level=_risk_for_hop(p, hop),  # type: ignore[arg-type]
            hop=hop,
        )
        for ep in file_endpoints.get(p, []):
            ep_id = f"ep:{ep}"
            if ep_id not in nodes:
                nodes[ep_id] = GraphNode(id=ep_id, label=ep, kind="endpoint", risk_level="high", hop=hop + 1)
            edges.append(GraphEdge(source=f"file:{p}", target=ep_id, relation="exposes"))
            if ep not in affected_endpoints:
                affected_endpoints.append(ep)
        for tbl in file_tables.get(p, []):
            tbl_id = f"tbl:{tbl}"
            if tbl_id not in nodes:
                nodes[tbl_id] = GraphNode(id=tbl_id, label=f"table:{tbl}", kind="table", risk_level="high", hop=hop + 1)
            edges.append(GraphEdge(source=f"file:{p}", target=tbl_id, relation="touches"))
            if tbl not in affected_tables:
                affected_tables.append(tbl)

    # Include import edges connecting visited files
    for e in forward_edges:
        if e.source in nodes and e.target in nodes:
            edges.append(e)

    # Link changed text against policy/SLA docs
    combined_changed_text = " ".join(
        [p for p in changed_set] + [ln.text for d in diffs for h in d.hunks for ln in h.lines if ln.kind in ("add", "del")]
    )
    changed_terms = {m.group(1).lower() for m in _POLICY_REF_RE.finditer(combined_changed_text)}
    for doc in policy_docs:
        doc_lower = (doc.path + " " + doc.content).lower()
        doc_terms = {m.group(1).lower() for m in _POLICY_REF_RE.finditer(doc_lower)}
        shared = sorted(changed_terms & doc_terms)
        if shared or any(ep.lower() in doc_lower for ep in affected_endpoints):
            pol_id = f"pol:{doc.path}"
            kind = "sla" if "sla" in doc.path.lower() else "policy"
            nodes[pol_id] = GraphNode(id=pol_id, label=Path(doc.path).name, kind=kind, risk_level="high", hop=1)
            affected_policies.append(doc.path)
            for p in sorted(changed_set)[:3]:
                edges.append(GraphEdge(source=f"file:{p}", target=pol_id, relation=f"governs({','.join(shared[:2]) or 'contract'})"))

    transitive = sorted(p for p, h in hops.items() if h > 0)
    max_hop = max(hops.values(), default=0)
    raw_score = (
        min(35.0, len(changed_set) * 7.0)
        + min(25.0, len(transitive) * 8.0)
        + min(20.0, len(affected_endpoints) * 6.5)
        + min(15.0, len(affected_tables) * 7.5)
        + min(15.0, len(affected_policies) * 7.5)
    )
    return BlastRadiusReport(
        nodes=list(nodes.values()),
        edges=edges,
        direct_files=sorted(changed_set),
        transitive_callers=transitive,
        affected_endpoints=affected_endpoints,
        affected_tables=affected_tables,
        affected_policies=affected_policies,
        max_hop=max_hop,
        blast_radius_score=round(min(100.0, raw_score), 1),
        cycles_detected=cycles_detected,
    )
