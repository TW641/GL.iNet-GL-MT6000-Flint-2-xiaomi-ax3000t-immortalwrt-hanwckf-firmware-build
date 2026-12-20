#!/usr/bin/env python3
"""
Step 15: Collect remaining verbatim anchors & cross-tree diffs for M4 Part B and M6.
Zero external dependencies (Python 3 stdlib only).
"""

import argparse
import difflib
import hashlib
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

TREES = ["h72", "y72", "c72", "h73", "y73", "c73"]
PREFIX = "15_m4b_m6_final_gaps"
MAX_PART_BYTES = 42000


def sha8(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:8]


def is_driver_root(p: Path) -> bool:
    return (p / "embedded" / "common" / "ft.c").is_file() or (
        p / "embedded" / "common" / "cmm_data.c"
    ).is_file()


def resolve_tree_root(base: Path) -> Optional[Path]:
    if not base.is_dir():
        return None
    if is_driver_root(base):
        return base
    candidates: List[Path] = []
    for root, dirs, _ in os.walk(base):
        rel_depth = len(Path(root).relative_to(base).parts)
        if rel_depth > 4:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        rp = Path(root)
        if is_driver_root(rp):
            candidates.append(rp)
            dirs[:] = []
    if candidates:
        candidates.sort(key=lambda x: len(x.parts))
        return candidates[0]
    return None


def discover_trees(cli_map: Dict[str, Optional[str]], search_root: Path) -> Dict[str, Optional[Path]]:
    resolved: Dict[str, Optional[Path]] = {}
    for t in TREES:
        raw = cli_map.get(t) or os.environ.get(f"TREE_{t.upper()}")
        if raw:
            resolved[t] = resolve_tree_root(Path(raw))
            continue
        found = None
        direct_candidates = [
            search_root / t,
            search_root / "trees" / t,
            search_root / "work" / t,
            search_root / "src" / t,
            search_root / "repos" / t,
            search_root / "drivers" / t,
        ]
        for cand in direct_candidates:
            r = resolve_tree_root(cand)
            if r is not None:
                found = r
                break
        if found is None:
            for root, dirs, _ in os.walk(search_root):
                rel_depth = len(Path(root).relative_to(search_root).parts)
                if rel_depth > 3:
                    dirs[:] = []
                    continue
                dirs[:] = [d for d in dirs if not d.startswith(".") and d != "out_step15"]
                if t in dirs:
                    r = resolve_tree_root(Path(root) / t)
                    if r is not None:
                        found = r
                        break
        resolved[t] = found
    return resolved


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
    ap = argparse.ArgumentParser(description="Step 15: M4 Part B + M6 final gap collector")
    ap.add_argument("--root", default=".", help="Workspace root to auto-discover trees")
    ap.add_argument("--out-dir", default="out_step15", help="Output directory")
    for t in TREES:
        ap.add_argument(f"--{t}", default=None, help=f"Explicit path to {t} tree")
    args = ap.parse_args()

    cli_map = {t: getattr(args, t) for t in TREES}
    trees = discover_trees(cli_map, Path(args.root).resolve())

    sections: List[str] = []

    tmap = ["=== [S0] DISCOVERED TREE ROOTS ==="]
    for t in TREES:
        tmap.append(f"  {t}: {trees[t] if trees[t] else '[MISSING]'}")
    sections.append("\n".join(tmap))

    # ------------------------------------------------------------------
    # [S1] M4 PART B REMAINING VERIFICATION ANCHORS
    # ------------------------------------------------------------------
    sections.append("=== [S1] M4 PART B REMAINING ANCHORS & CROSS-TREE DIFFS ===")

    # 1. All callers of de_fragment_data_pkt across h72, h73, c73
    sections.append(section_grep(trees, "h72", "embedded", r"\bde_fragment_data_pkt\b", ctx=4))
    sections.append(section_grep(trees, "h73", "embedded", r"\bde_fragment_data_pkt\b", ctx=4))
    sections.append(section_grep(trees, "c73", "embedded", r"\bde_fragment_data_pkt\b", ctx=4))

    # 2. FRAGMENT_FRAME struct definition across h72 & h73
    sections.append(
        section_struct_or_macro(trees, "h73", "embedded/include", r"struct\s+_FRAGMENT_FRAME\b", max_lines=40)
    )
    sections.append(
        section_struct_or_macro(trees, "h72", "embedded/include", r"struct\s+_FRAGMENT_FRAME\b", max_lines=40)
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

    # 4. Exact function definitions in embedded/common/ft.c (fixing Step 14 call-site regex bug)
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
