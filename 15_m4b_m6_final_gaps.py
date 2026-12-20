#!/usr/bin/env python3
"""
Step 15 (v2): Collect remaining verbatim anchors & cross-tree diffs for M4 Part B and M6.
Zero external dependencies (Python 3 stdlib only).

Tree discovery order:
  1. Explicit CLI flags (--h72 .. --c73) or env vars (TREE_H72 .. TREE_C73)
  2. Auto-inherit exact tree paths from sibling 14_m5_m6_final_gaps.py (or earlier 1[0-4]_*.py)
  3. Deep filesystem scan (depth <= 12) across --root, GITHUB_WORKSPACE, RUNNER_TEMP, /tmp
     matching embedded/common/ft.c by token (h72/y72/c72/h73/y73/c73) or vendor+version name
"""

import argparse
import ast
import difflib
import hashlib
import importlib.util
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

TREES = ["h72", "y72", "c72", "h73", "y73", "c73"]
PREFIX = "15_m4b_m6_final_gaps"
MAX_PART_BYTES = 42000
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    "node_modules",
    "out_14",
    "out_15",
    "out_step15",
}


def sha8(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:8]


def is_driver_root(p: Path) -> bool:
    return (p / "embedded" / "common" / "ft.c").is_file() or (
        p / "embedded" / "common" / "cmm_data.c"
    ).is_file()


def resolve_tree_root(base: Path, max_depth: int = 12) -> Optional[Path]:
    try:
        if not base.is_dir():
            return None
    except OSError:
        return None
    if is_driver_root(base):
        return base.resolve()
    candidates: List[Path] = []
    for root, dirs, _ in os.walk(base, followlinks=False):
        try:
            rel_depth = len(Path(root).relative_to(base).parts)
        except ValueError:
            rel_depth = max_depth + 1
        if rel_depth > max_depth:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in SKIP_DIRS]
        rp = Path(root)
        if is_driver_root(rp):
            candidates.append(rp.resolve())
            dirs[:] = []
    if candidates:
        candidates.sort(key=lambda x: len(x.parts))
        return candidates[0]
    return None


def _is_safe_to_import(py_path: Path) -> bool:
    """Return True if executing module top-level has no side-effect function calls."""
    try:
        src = py_path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=str(py_path))
    except Exception:
        return False

    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            continue
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        if isinstance(node, ast.If):
            t = node.test
            if (
                isinstance(t, ast.Compare)
                and isinstance(t.left, ast.Name)
                and t.left.id == "__name__"
            ):
                continue
            return False
        return False
    return True


def _extract_trees_from_prior_script(py_path: Path) -> Dict[str, Path]:
    """Try to extract the 6-tree mapping from an earlier working script (e.g. 14_m5_m6_final_gaps.py)."""
    found: Dict[str, Path] = {}
    if not py_path.is_file():
        return found

    # Attempt 1: safe module import if top-level is side-effect free
    if _is_safe_to_import(py_path):
        try:
            spec = importlib.util.spec_from_file_location("_prior_collector", str(py_path))
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                for _, val in vars(mod).items():
                    if isinstance(val, dict):
                        keys_lower = {str(k).lower(): k for k in val.keys()}
                        if all(t in keys_lower for t in TREES):
                            for t in TREES:
                                v = val[keys_lower[t]]
                                if isinstance(v, (str, os.PathLike)):
                                    r = resolve_tree_root(Path(v))
                                    if r is not None:
                                        found[t] = r
                            if len(found) == len(TREES):
                                return found
                for fn_name in ("discover_trees", "get_trees", "find_trees", "load_trees", "resolve_trees"):
                    fn = getattr(mod, fn_name, None)
                    if callable(fn):
                        try:
                            res = fn()
                            if isinstance(res, dict):
                                for t in TREES:
                                    v = res.get(t)
                                    if isinstance(v, (str, os.PathLike)):
                                        r = resolve_tree_root(Path(v))
                                        if r is not None:
                                            found[t] = r
                                if len(found) == len(TREES):
                                    return found
                        except Exception:
                            pass
        except Exception:
            pass

    # Attempt 2: static AST extraction of dict literals mapping h72..c73 -> path strings
    try:
        src = py_path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=str(py_path))
        base_dirs = [Path.cwd(), py_path.parent]
        ws = os.environ.get("GITHUB_WORKSPACE")
        if ws:
            base_dirs.append(Path(ws))
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for k_node, v_node in zip(node.keys, node.values):
                    if (
                        isinstance(k_node, ast.Constant)
                        and isinstance(k_node.value, str)
                        and k_node.value.lower() in TREES
                        and isinstance(v_node, ast.Constant)
                        and isinstance(v_node.value, str)
                    ):
                        t = k_node.value.lower()
                        raw_p = Path(os.path.expandvars(v_node.value))
                        candidates = [raw_p] if raw_p.is_absolute() else [bd / raw_p for bd in base_dirs]
                        for c in candidates:
                            r = resolve_tree_root(c)
                            if r is not None:
                                found[t] = r
                                break
    except Exception:
        pass

    return found


def _classify_driver_path(p: Path) -> Optional[str]:
    """Classify a discovered driver root path into one of h72/y72/c72/h73/y73/c73."""
    s = p.as_posix().lower()
    for t in TREES:
        if re.search(rf"(^|[^a-z0-9]){t}([^a-z0-9]|$)", s):
            return t

    ver = None
    if re.search(r"7[\._-]?6[\._-]?7[\._-]?2|(^|[^0-9])7672([^0-9]|$)", s):
        ver = "72"
    elif re.search(r"7[\._-]?6[\._-]?7[\._-]?3|(^|[^0-9])7673([^0-9]|$)", s):
        ver = "73"

    vendor = None
    if re.search(r"hanwckf|immortalwrt[-_]?mt798x|padavanonly", s):
        vendor = "h"
    elif re.search(r"yuzhii|yu7[23]", s):
        vendor = "y"
    elif re.search(r"coolsnowwolf|lede|csw", s):
        vendor = "c"

    if vendor and ver:
        return f"{vendor}{ver}"
    return None


def _scan_all_driver_roots(roots_to_scan: List[Path], max_depth: int = 12) -> List[Path]:
    found: List[Path] = []
    seen_real: Set[Path] = set()
    for base in roots_to_scan:
        try:
            if not base.is_dir():
                continue
            base_res = base.resolve()
        except OSError:
            continue
        for root, dirs, _ in os.walk(base_res, followlinks=False):
            try:
                rel_depth = len(Path(root).relative_to(base_res).parts)
            except ValueError:
                rel_depth = max_depth + 1
            if rel_depth > max_depth:
                dirs[:] = []
                continue
            dirs[:] = [
                d
                for d in dirs
                if not d.startswith(".")
                and d not in SKIP_DIRS
                and not d.startswith("systemd-")
            ]
            rp = Path(root)
            if is_driver_root(rp):
                res = rp.resolve()
                if res not in seen_real:
                    seen_real.add(res)
                    found.append(res)
                dirs[:] = []
    return found


def discover_trees(
    cli_map: Dict[str, Optional[str]], search_root: Path
) -> Tuple[Dict[str, Optional[Path]], List[str]]:
    notes: List[str] = []
    resolved: Dict[str, Optional[Path]] = {t: None for t in TREES}

    # Layer 1: CLI / env vars
    for t in TREES:
        raw = cli_map.get(t) or os.environ.get(f"TREE_{t.upper()}")
        if raw:
            r = resolve_tree_root(Path(raw))
            if r is not None:
                resolved[t] = r
                notes.append(f"  [CLI/ENV] {t} -> {r}")

    # Layer 2: Inherit exact mapping from 14_m5_m6_final_gaps.py or earlier scripts
    if any(resolved[t] is None for t in TREES):
        script_dirs = [
            Path.cwd(),
            Path(__file__).resolve().parent,
            search_root,
        ]
        ws = os.environ.get("GITHUB_WORKSPACE")
        if ws:
            script_dirs.append(Path(ws))
            script_dirs.append(Path(ws) / "scripts")
        candidate_scripts: List[Path] = []
        seen_s: Set[Path] = set()
        for sd in script_dirs:
            if not sd.is_dir():
                continue
            for pat in ("14_*.py", "13_*.py", "12_*.py", "11_*.py", "10_*.py"):
                for sp in sorted(sd.glob(pat)):
                    res = sp.resolve()
                    if res not in seen_s and res != Path(__file__).resolve():
                        seen_s.add(res)
                        candidate_scripts.append(res)
        for sp in candidate_scripts:
            inherited = _extract_trees_from_prior_script(sp)
            if inherited:
                notes.append(f"  [INHERITED from {sp.name}] keys={sorted(inherited.keys())}")
                for t, p in inherited.items():
                    if resolved[t] is None:
                        resolved[t] = p
                if all(resolved[t] is not None for t in TREES):
                    break

    # Layer 3: Deep unconstrained filesystem scan
    if any(resolved[t] is None for t in TREES):
        scan_bases: List[Path] = [search_root, Path.cwd()]
        for env_k in ("GITHUB_WORKSPACE", "RUNNER_TEMP", "HOME"):
            v = os.environ.get(env_k)
            if v:
                scan_bases.append(Path(v))
        try:
            scan_bases.append(search_root.parent)
        except Exception:
            pass
        scan_bases.append(Path("/tmp"))

        dedup_bases: List[Path] = []
        seen_b: Set[Path] = set()
        for b in scan_bases:
            try:
                br = b.resolve()
                if br.is_dir() and br not in seen_b and br != Path("/"):
                    seen_b.add(br)
                    dedup_bases.append(br)
            except OSError:
                continue

        all_roots = _scan_all_driver_roots(dedup_bases, max_depth=12)
        notes.append(f"  [DEEP SCAN] found {len(all_roots)} driver root(s):")
        for dr in all_roots:
            tag = _classify_driver_path(dr)
            notes.append(f"    - {dr}  => classified={tag}")
            if tag and resolved[tag] is None:
                resolved[tag] = dr

    return resolved, notes


def read_lines(root: Optional[Path], rel_path: str) -> Optional[List[str]]:
    if root is None:
        return None
    fp = root / rel_path
    if not fp.is_file():
        return None
    return fp.read_text(encoding="utf-8", errors="replace").splitlines()


def format_numbered(lines: List[str], start_1based: int) -> str:
    return "\n".join(f"{start_1based + i:5d}: {ln}" for i, ln in enumerate(lines))


def strip_c_comments_and_strings(line: str, in_block: bool) -> Tuple[str, bool]:
    out = []
    i = 0
    n = len(line)
    in_str = None
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 2
            else:
                i += 1
            continue
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block = True
            i += 2
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), in_block


def find_func_definition(lines: List[str], func_name: str) -> Optional[Tuple[int, int]]:
    """
    Find a C function DEFINITION (never a call site or prototype).
    Returns 1-based inclusive (start_line, end_line).
    """
    pat = re.compile(rf"\b{re.escape(func_name)}\s*\(")
    ctrl_kw = re.compile(r"^\s*(if|while|for|switch|return|else|case|goto)\b")
    n = len(lines)

    for idx in range(n):
        raw = lines[idx]
        if not pat.search(raw):
            continue
        if raw.startswith("\t") or raw.startswith("  "):
            continue
        if ctrl_kw.match(raw):
            continue
        if raw.lstrip().startswith(("//", "/*", "*", "#")):
            continue

        sig_start = idx
        while sig_start > 0 and sig_start >= idx - 2:
            prev = lines[sig_start - 1].strip()
            if not prev or prev.endswith((";", "}", "{", "*/")) or prev.startswith("#"):
                break
            if re.match(
                r"^(static|inline|extern|VOID|INT|UINT|UINT8|UINT16|UINT32|USHORT|"
                r"UCHAR|BOOLEAN|CHAR|ULONG|NDIS_STATUS|P\w+|struct\s+\w+)\b",
                prev,
            ):
                sig_start -= 1
            else:
                break

        in_block = False
        paren_depth = 0
        seen_open_paren = False
        brace_line = None
        for j in range(idx, min(idx + 35, n)):
            cleaned, in_block = strip_c_comments_and_strings(lines[j], in_block)
            for ch in cleaned:
                if ch == "(":
                    paren_depth += 1
                    seen_open_paren = True
                elif ch == ")":
                    paren_depth -= 1
                elif seen_open_paren and paren_depth == 0:
                    if ch == ";":
                        brace_line = -1
                        break
                    if ch == "{":
                        brace_line = j
                        break
            if brace_line is not None:
                break

        if brace_line is None or brace_line < 0:
            continue

        depth = 0
        in_block = False
        col0_close = None
        for k in range(brace_line, min(brace_line + 800, n)):
            cleaned, in_block = strip_c_comments_and_strings(lines[k], in_block)
            if k > brace_line + 2 and lines[k].startswith("}") and col0_close is None:
                col0_close = k
            for ch in cleaned:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        return (sig_start + 1, k + 1)
        if col0_close is not None:
            return (sig_start + 1, col0_close + 1)
    return None


def section_func_all_trees(trees: Dict[str, Optional[Path]], rel_path: str, func_name: str) -> str:
    out = [f"### FUNC: {rel_path} :: {func_name}"]
    seen: Dict[str, Tuple[str, int, int]] = {}
    for t in TREES:
        lines = read_lines(trees[t], rel_path)
        if lines is None:
            out.append(f"[MISSING FILE] {t}:{rel_path}")
            continue
        span = find_func_definition(lines, func_name)
        if span is None:
            out.append(f"[NOT FOUND] {t}:{rel_path} :: {func_name}")
            continue
        s, e = span
        body_lines = lines[s - 1 : e]
        raw_body = "\n".join(body_lines)
        h = sha8(raw_body)
        if h in seen:
            ref_t, ref_s, ref_e = seen[h]
            offset = s - ref_s
            out.append(
                f"[IDENTICAL] {t}:{rel_path} L{s}-L{e} sha8={h} "
                f"(== {ref_t} L{ref_s}-L{ref_e}, offset={offset:+d})"
            )
        else:
            seen[h] = (t, s, e)
            out.append(f"[UNIQUE] {t}:{rel_path} L{s}-L{e} sha8={h}")
            out.append(format_numbered(body_lines, s))
    return "\n".join(out)


def section_udiff(
    trees: Dict[str, Optional[Path]],
    rel_path: str,
    t_old: str,
    t_new: str,
    context: int = 3,
    filter_regex: Optional[str] = None,
    max_unfiltered_lines: int = 260,
) -> str:
    out = [f"### UDIFF: {rel_path} ({t_old} -> {t_new})"]
    l_old = read_lines(trees[t_old], rel_path)
    l_new = read_lines(trees[t_new], rel_path)
    if l_old is None or l_new is None:
        out.append(f"[MISSING] {t_old}={l_old is not None}, {t_new}={l_new is not None}")
        return "\n".join(out)
    if l_old == l_new:
        out.append("[IDENTICAL]")
        return "\n".join(out)
    diff = list(
        difflib.unified_diff(
            l_old,
            l_new,
            fromfile=f"{t_old}/{rel_path}",
            tofile=f"{t_new}/{rel_path}",
            lineterm="",
            n=context,
        )
    )
    if filter_regex and len(diff) > max_unfiltered_lines:
        rx = re.compile(filter_regex)
        header = diff[:2]
        hunks: List[List[str]] = []
        cur: List[str] = []
        for ln in diff[2:]:
            if ln.startswith("@@ "):
                if cur:
                    hunks.append(cur)
                cur = [ln]
            else:
                cur.append(ln)
        if cur:
            hunks.append(cur)
        kept = [h for h in hunks if any(rx.search(x) for x in h)]
        out.append(
            f"[FILTERED HUNKS: kept {len(kept)}/{len(hunks)} hunks matching /{filter_regex}/ "
            f"(full diff was {len(diff)} lines)]"
        )
        if kept:
            out.extend(header)
            for h in kept:
                out.extend(h)
        else:
            out.append("[NO MATCHING HUNKS]")
    else:
        out.extend(diff)
    return "\n".join(out)


def section_range(
    trees: Dict[str, Optional[Path]], t: str, rel_path: str, start_1: int, end_1: Optional[int]
) -> str:
    lines = read_lines(trees[t], rel_path)
    if lines is None:
        return f"### RANGE: {t}:{rel_path} L{start_1}-L{end_1 or 'EOF'}\n[MISSING FILE]"
    s = max(1, start_1)
    e = len(lines) if end_1 is None else min(len(lines), end_1)
    out = [f"### RANGE: {t}:{rel_path} L{s}-L{e}"]
    out.append(format_numbered(lines[s - 1 : e], s))
    return "\n".join(out)


def section_anchor_all_trees(
    trees: Dict[str, Optional[Path]],
    rel_path: str,
    label: str,
    anchor_regex: str,
    before: int,
    after: int,
    occurrence: int = 0,
) -> str:
    """Extract a verbatim window around an anchor regex across all 6 trees, deduplicated."""
    out = [f"### ANCHOR: {rel_path} :: {label} (/{anchor_regex}/ occ={occurrence})"]
    rx = re.compile(anchor_regex)
    seen: Dict[str, Tuple[str, int, int]] = {}
    for t in TREES:
        lines = read_lines(trees[t], rel_path)
        if lines is None:
            out.append(f"[MISSING FILE] {t}:{rel_path}")
            continue
        hits = [i for i, ln in enumerate(lines) if rx.search(ln)]
        if len(hits) <= occurrence:
            out.append(f"[NOT FOUND] {t}:{rel_path} (hits={len(hits)})")
            continue
        idx = hits[occurrence]
        s = max(0, idx - before)
        e = min(len(lines), idx + after + 1)
        win = lines[s:e]
        h = sha8("\n".join(win))
        if h in seen:
            ref_t, ref_s, ref_e = seen[h]
            out.append(
                f"[IDENTICAL] {t}:{rel_path} L{s + 1}-L{e} sha8={h} "
                f"(== {ref_t} L{ref_s}-L{ref_e}, offset={(s + 1) - ref_s:+d})"
            )
        else:
            seen[h] = (t, s + 1, e)
            out.append(f"[UNIQUE] {t}:{rel_path} L{s + 1}-L{e} sha8={h}")
            out.append(format_numbered(win, s + 1))
    return "\n".join(out)


def section_grep(
    trees: Dict[str, Optional[Path]],
    t: str,
    subdir: str,
    pattern: str,
    ctx: int = 3,
    max_hits: int = 60,
    exts: Tuple[str, ...] = (".c", ".h", ".mk", "Makefile", "Kconfig"),
) -> str:
    out = [f"### GREP: {t}:{subdir} | /{pattern}/ (ctx={ctx})"]
    root = trees[t]
    if root is None:
        out.append("[MISSING TREE]")
        return "\n".join(out)
    base = root / subdir if subdir and subdir != "." else root
    if not base.exists():
        out.append(f"[MISSING SUBDIR: {base}]")
        return "\n".join(out)

    rx = re.compile(pattern)
    hits = 0
    for r, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for fn in sorted(files):
            if not (fn.endswith(exts) or fn in exts):
                continue
            fp = Path(r) / fn
            rel = fp.relative_to(root).as_posix()
            try:
                lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for idx, ln in enumerate(lines):
                if rx.search(ln):
                    hits += 1
                    if hits > max_hits:
                        out.append(f"[TRUNCATED: > {max_hits} hits]")
                        return "\n".join(out)
                    s = max(0, idx - ctx)
                    e = min(len(lines), idx + ctx + 1)
                    out.append(f"[HIT #{hits}] {t}:{rel} L{s + 1}-L{e}")
                    out.append(format_numbered(lines[s:e], s + 1))
    if hits == 0:
        out.append("[NO HITS]")
    return "\n".join(out)


def section_struct_or_macro(
    trees: Dict[str, Optional[Path]],
    t: str,
    subdir: str,
    pattern: str,
    max_lines: int = 80,
) -> str:
    out = [f"### DEF: {t}:{subdir} | /{pattern}/"]
    root = trees[t]
    if root is None:
        out.append("[MISSING TREE]")
        return "\n".join(out)
    base = root / subdir
    if not base.exists():
        out.append(f"[MISSING SUBDIR: {base}]")
        return "\n".join(out)

    rx = re.compile(pattern)
    found = 0
    for r, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for fn in sorted(files):
            if not fn.endswith(".h"):
                continue
            fp = Path(r) / fn
            rel = fp.relative_to(root).as_posix()
            lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
            for idx, ln in enumerate(lines):
                if rx.search(ln):
                    found += 1
                    if ln.lstrip().startswith("#define"):
                        end = idx
                        while end < len(lines) and lines[end].rstrip().endswith("\\"):
                            end += 1
                        end = min(len(lines) - 1, end)
                    else:
                        depth = 0
                        seen_brace = False
                        end = idx
                        in_block = False
                        for k in range(idx, min(len(lines), idx + max_lines)):
                            cleaned, in_block = strip_c_comments_and_strings(lines[k], in_block)
                            for ch in cleaned:
                                if ch == "{":
                                    depth += 1
                                    seen_brace = True
                                elif ch == "}":
                                    depth -= 1
                            end = k
                            if seen_brace and depth == 0 and ";" in cleaned:
                                break
                    out.append(f"[DEF #{found}] {t}:{rel} L{idx + 1}-L{end + 1}")
                    out.append(format_numbered(lines[idx : end + 1], idx + 1))
    if found == 0:
        out.append("[NO HITS]")
    return "\n".join(out)


def find_file_with_func(root: Optional[Path], subdir: str, func_name: str) -> Optional[str]:
    if root is None:
        return None
    base = root / subdir
    if not base.exists():
        return None
    pat = re.compile(rf"\b{re.escape(func_name)}\s*\(")
    for r, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for fn in sorted(files):
            if not fn.endswith(".c"):
                continue
            fp = Path(r) / fn
            lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
            if any(pat.search(ln) for ln in lines):
                if find_func_definition(lines, func_name) is not None:
                    return fp.relative_to(root).as_posix()
    return None


def split_into_parts(sections: List[str], max_bytes: int) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    cur_len = 0

    def flush():
        nonlocal cur, cur_len
        if cur:
            parts.append("\n\n".join(cur) + "\n")
            cur = []
            cur_len = 0

    for sec in sections:
        sec_bytes = len(sec.encode("utf-8")) + 2
        if sec_bytes > max_bytes:
            flush()
            chunk_lines: List[str] = []
            chunk_len = 0
            for ln in sec.splitlines():
                lb = len(ln.encode("utf-8")) + 1
                if chunk_lines and chunk_len + lb > max_bytes:
                    parts.append("\n".join(chunk_lines) + "\n")
                    chunk_lines = []
                    chunk_len = 0
                chunk_lines.append(ln)
                chunk_len += lb
            if chunk_lines:
                parts.append("\n".join(chunk_lines) + "\n")
            continue
        if cur and cur_len + sec_bytes > max_bytes:
            flush()
        cur.append(sec)
        cur_len += sec_bytes
    flush()
    return parts


def main() -> int:
    ap = argparse.ArgumentParser(description="Step 15 (v2): M4 Part B + M6 final gap collector")
    ap.add_argument("--root", default=".", help="Workspace root to auto-discover trees")
    ap.add_argument("--out-dir", default="out_15", help="Output directory")
    for t in TREES:
        ap.add_argument(f"--{t}", default=None, help=f"Explicit path to {t} tree")
    args = ap.parse_args()

    cli_map = {t: getattr(args, t) for t in TREES}
    trees, diag_notes = discover_trees(cli_map, Path(args.root).resolve())

    tmap = ["=== [S0] DISCOVERED TREE ROOTS ==="]
    for t in TREES:
        tmap.append(f"  {t}: {trees[t] if trees[t] else '[MISSING]'}")
    if diag_notes:
        tmap.append("--- Discovery Trace ---")
        tmap.extend(diag_notes)
    print("\n".join(tmap))

    missing = [t for t in TREES if trees[t] is None]
    if missing:
        print(f"\n[ERROR] Missing tree roots: {missing}", file=sys.stderr)
        print(f"[DIAG] cwd={Path.cwd()} GITHUB_WORKSPACE={os.environ.get('GITHUB_WORKSPACE')}", file=sys.stderr)
        try:
            print("[DIAG] cwd entries:", sorted(p.name for p in Path.cwd().iterdir()), file=sys.stderr)
        except OSError:
            pass
        return 1

    sections: List[str] = ["\n".join(tmap)]

    # ------------------------------------------------------------------
    # [S1] M4 PART B REMAINING VERIFICATION ANCHORS
    # ------------------------------------------------------------------
    sections.append("=== [S1] M4 PART B REMAINING ANCHORS & CROSS-TREE DIFFS ===")

    # 1. All callers of de_fragment_data_pkt across h72, h73, c73
    sections.append(section_grep(trees, "h72", "embedded", r"\bde_fragment_data_pkt\b", ctx=4))
    sections.append(section_grep(trees, "h73", "embedded", r"\bde_fragment_data_pkt\b", ctx=4))
    sections.append(section_grep(trees, "c73", "embedded", r"\bde_fragment_data_pkt\b", ctx=4))

    # 2. FRAGMENT_FRAME struct & WTBL_CIPHER_* enum definitions
    sections.append(
        section_struct_or_macro(trees, "h73", "embedded/include", r"struct\s+_FRAGMENT_FRAME\b", max_lines=40)
    )
    sections.append(
        section_struct_or_macro(trees, "h72", "embedded/include", r"struct\s+_FRAGMENT_FRAME\b", max_lines=40)
    )
    sections.append(
        section_grep(trees, "h73", "embedded/include", r"WTBL_CIPHER_NONE|WTBL_CIPHER_TKIP_MIC", ctx=4, max_hits=15)
    )

    # 3. ap_data.c cross-tree diffs + anchor windows across all 6 trees
    ap_data_filter = r"de_fragment_data_pkt|IsolateInterStaTraffic|A4_CONN|pMovedEntry|bFragment|pFragment|FrDs == 1"
    for pair in [("h72", "h73"), ("h72", "y72"), ("h72", "c72"), ("h73", "y73")]:
        sections.append(
            section_udiff(trees, "embedded/ap/ap_data.c", pair[0], pair[1], filter_regex=ap_data_filter)
        )
    sections.append(
        section_anchor_all_trees(
            trees,
            "embedded/ap/ap_data.c",
            "A4_CONN_4ADDR_BLOCK",
            r"\(pFmeCtrl->FrDs == 1\) && \(pFmeCtrl->ToDs == 1\)",
            before=6,
            after=115,
            occurrence=0,
        )
    )
    sections.append(
        section_anchor_all_trees(
            trees,
            "embedded/ap/ap_data.c",
            "ISOLATE_INTER_STA_MCAST",
            r"bSigmaEnabled == TRUE",
            before=6,
            after=10,
            occurrence=0,
        )
    )
    sections.append(
        section_anchor_all_trees(
            trees,
            "embedded/ap/ap_data.c",
            "DEFRAG_CALLER_1",
            r"de_fragment_data_pkt\s*\(",
            before=15,
            after=15,
            occurrence=0,
        )
    )
    sections.append(
        section_anchor_all_trees(
            trees,
            "embedded/ap/ap_data.c",
            "DEFRAG_CALLER_2_TO_END",
            r"de_fragment_data_pkt\s*\(",
            before=12,
            after=85,
            occurrence=1,
        )
    )

    # 4. sta_data.c cross-tree diffs + anchor windows across all 6 trees
    sta_data_filter = r"de_fragment_data_pkt|bFragment|pFragment|rtmp_chk_tkip_mic"
    for pair in [("h72", "h73"), ("h72", "y72"), ("h72", "c72"), ("h73", "y73")]:
        sections.append(
            section_udiff(trees, "embedded/sta/sta_data.c", pair[0], pair[1], filter_regex=sta_data_filter)
        )
    sections.append(
        section_anchor_all_trees(
            trees,
            "embedded/sta/sta_data.c",
            "STA_DEFRAG_CALLER_1",
            r"de_fragment_data_pkt\s*\(",
            before=15,
            after=15,
            occurrence=0,
        )
    )
    sections.append(
        section_anchor_all_trees(
            trees,
            "embedded/sta/sta_data.c",
            "STA_DEFRAG_CALLER_2_TO_END",
            r"de_fragment_data_pkt\s*\(",
            before=12,
            after=55,
            occurrence=1,
        )
    )

    # ------------------------------------------------------------------
    # [S2] M6 (802.11r FT) REMAINING VERIFICATION ANCHORS
    # ------------------------------------------------------------------
    sections.append("=== [S2] M6 (802.11r FT) CROSS-TREE DIFFS & EXACT DEFINITIONS ===")

    # 1. ap_ftkd.c cross-tree diffs + full context around L280-L375 & L505-L585
    for pair in [("h72", "y72"), ("h72", "c72"), ("h73", "y73")]:
        sections.append(section_udiff(trees, "embedded/ap/ap_ftkd.c", pair[0], pair[1]))
    sections.append(section_range(trees, "h73", "embedded/ap/ap_ftkd.c", 280, 375))
    sections.append(section_range(trees, "h73", "embedded/ap/ap_ftkd.c", 505, 585))

    # 2. FT_KDP_SIGNAL / FT_KDP_EVT_HEADER / RT_SIGNAL_STRUC structs
    for pat in [
        r"struct\s+_FT_KDP_SIGNAL\b|typedef\s+struct.*FT_KDP_SIGNAL",
        r"struct\s+_FT_KDP_EVT_HEADER\b",
        r"struct\s+_RT_SIGNAL_STRUC\b|RT_SIGNAL_STRUC_HDR_SIZE",
    ]:
        sections.append(section_struct_or_macro(trees, "h73", "embedded/include", pat, max_lines=50))

    # 3. embedded/common/ft.c cross-tree diffs across all 6 trees
    for pair in [
        ("h72", "h73"),
        ("h72", "y72"),
        ("h72", "c72"),
        ("h73", "y73"),
        ("h73", "c73"),
    ]:
        sections.append(section_udiff(trees, "embedded/common/ft.c", pair[0], pair[1]))

    # 4. Exact function definitions in embedded/common/ft.c
    for fn in [
        "FT_FillFtIeInfo",
        "FT_FillMdIeInfo",
        "FT_AuthReqHandler",
        "FT_RIC_ResourceRequestHandle",
        "FT_CalculateMIC",
    ]:
        sections.append(section_func_all_trees(trees, "embedded/common/ft.c", fn))

    # 5. Locate & extract parse_ft_ie, parse_md_ie, parse_rsn_ie, AES_Key_Unwrap
    for fn in ["parse_ft_ie", "parse_md_ie", "parse_rsn_ie", "AES_Key_Unwrap"]:
        found_rel = find_file_with_func(trees["h73"], "embedded", fn)
        if found_rel:
            sections.append(section_func_all_trees(trees, found_rel, fn))
        else:
            sections.append(f"### FUNC: [NOT LOCATED in h73:embedded] :: {fn}")

    # 6. Callers of FT_FTIeParse, FT_ExtractGTKSubIe, FT_AuthConfirmHandler, FT_AssocReqHandler
    sections.append(
        section_grep(
            trees,
            "h73",
            "embedded",
            r"\b(FT_FTIeParse|FT_ExtractGTKSubIe|FT_AuthConfirmHandler|FT_AssocReqHandler)\s*\(",
            ctx=4,
        )
    )

    # 7. FT struct definitions & constants
    for pat in [
        r"struct\s+GNU_PACKED\s+_FT_FTIE\b|struct\s+_FT_FTIE\b",
        r"struct\s+GNU_PACKED\s+_FT_OPTION_FIELD\b|struct\s+_FT_OPTION_FIELD\b",
        r"struct\s+_FT_FTIE_INFO\b",
        r"struct\s+_FT_INFO\b",
        r"#define\s+MAX_LEN_GTK\b|#define\s+MAX_RICIES_LEN\b|#define\s+FT_ROKH_ID_LEN\b|#define\s+FT_R1KH_ID_LEN\b",
    ]:
        sections.append(section_struct_or_macro(trees, "h73", "embedded/include", pat, max_lines=60))

    # 8. sta/ft_auth.c remaining lines + cross-tree diffs + Makefile references
    for pair in [("h72", "y72"), ("h72", "c72"), ("h73", "y73")]:
        sections.append(section_udiff(trees, "embedded/sta/ft_auth.c", pair[0], pair[1]))
    sections.append(section_range(trees, "h73", "embedded/sta/ft_auth.c", 110, None))
    sections.append(section_grep(trees, "h73", ".", r"ft_auth\.|PeerFtAuthRspSanity", ctx=2))

    # ------------------------------------------------------------------
    # [S3] KERNEL / CRYPTO COMPAT CHECK (crypto_memneq & memzero_explicit)
    # ------------------------------------------------------------------
    sections.append("=== [S3] KERNEL & CRYPTO COMPAT HEADERS CHECK ===")
    sections.append(
        section_grep(
            trees,
            "h73",
            "os",
            r"LINUX_VERSION_CODE|KERNEL_VERSION\s*\(\s*[56]\s*,|crypto/|memzero_explicit",
            ctx=2,
            max_hits=40,
        )
    )
    sections.append(
        section_grep(
            trees,
            "c73",
            "embedded",
            r"#include\s*<crypto/|crypto_memneq|memzero_explicit",
            ctx=2,
            max_hits=40,
        )
    )

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    parts = split_into_parts(sections, MAX_PART_BYTES)
    total = len(parts)
    guide_lines = [f"=== {PREFIX} UPLOAD GUIDE (TOTAL PARTS: {total}) ==="]

    for idx, body in enumerate(parts, 1):
        fname = f"{PREFIX}_p{idx}of{total}.txt"
        body_lines = len(body.splitlines())
        body_bytes = len(body.encode("utf-8"))
        body_sha = sha8(body)
        full_text = (
            f"=== FILE: {fname} | PART {idx}/{total} | "
            f"BODY_LINES: {body_lines} | BODY_BYTES: {body_bytes} ===\n\n"
            f"{body}\n"
            f"=== EOF: {fname} | SHA256_8: {body_sha} ===\n"
        )
        fpath = out_dir / fname
        fpath.write_text(full_text, encoding="utf-8")
        full_bytes = len(full_text.encode("utf-8"))
        guide_lines.append(
            f"  [{idx}/{total}] {fname} | lines={body_lines} | bytes={full_bytes} | sha8={body_sha}"
        )

    guide_text = "\n".join(guide_lines) + "\n"
    (out_dir / f"{PREFIX}_UPLOAD_GUIDE.txt").write_text(guide_text, encoding="utf-8")
    print(guide_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
