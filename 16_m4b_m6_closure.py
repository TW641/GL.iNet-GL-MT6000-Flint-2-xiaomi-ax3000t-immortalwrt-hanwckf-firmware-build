#!/usr/bin/env python3
"""
16_m4b_m6_closure.py
Closure extractor for the final remaining M4 Part B (defrag atomic bundle)
and M6 (ap_ftkd.c + ft.c remaining 4 functions + exact struct definitions) gaps.

Outputs chunked text files (~38 KB/part) with SHA256_8 checksums and upload guide.
"""

import argparse
import difflib
import hashlib
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

TREES = ("h72", "y72", "c72", "h73", "y73", "c73")
MAX_PART_BYTES = 38 * 1024
OUT_PREFIX = "16_m4b_m6_closure"


def sha8(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:8]


def resolve_tree_root(raw_path: str) -> Path:
    p = Path(raw_path).resolve()
    if (p / "embedded").is_dir():
        return p
    if (p / "mt_wifi" / "embedded").is_dir():
        return (p / "mt_wifi").resolve()
    return p


def read_lines(path: Path) -> Optional[List[str]]:
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def fmt_numbered(lines: List[str], start_1based: int) -> str:
    return "\n".join(f"{idx:5d}: {ln}" for idx, ln in enumerate(lines, start=start_1based))


def find_func_span(lines: List[str], func_name: str) -> Optional[Tuple[int, int]]:
    """
    Locate C function definition span (0-based inclusive start, exclusive end).
    Handles return type on same line or previous line, skips prototypes ending with ';'.
    """
    sig_re = re.compile(rf"\b{re.escape(func_name)}\s*\(")
    n = len(lines)
    for i, ln in enumerate(lines):
        if not sig_re.search(ln):
            continue
        stripped = ln.strip()
        if stripped.startswith(("*", "//", "/*", "#")):
            continue
        if stripped.startswith(("if", "while", "for", "switch", "return")):
            continue
        brace_line = None
        for j in range(i, min(n, i + 25)):
            s_clean = re.sub(r"/\*.*?\*/", "", lines[j])
            s_clean = re.sub(r"//.*", "", s_clean)
            if ";" in s_clean and "{" not in s_clean.split(";", 1)[0]:
                break
            if "{" in s_clean:
                brace_line = j
                break
        if brace_line is None:
            continue
        start = i
        if i > 0:
            prev = lines[i - 1].strip()
            if prev and not prev.endswith((";", "}", "{", "*/", ":")) and not prev.startswith(("#", "//", "/*")):
                start = i - 1
        depth = 0
        end = None
        for k in range(brace_line, n):
            s_clean = re.sub(r'"(?:\\.|[^"\\])*"', '""', lines[k])
            s_clean = re.sub(r"'(?:\\.|[^'\\])*'", "''", s_clean)
            s_clean = re.sub(r"/\*.*?\*/", "", s_clean)
            s_clean = re.sub(r"//.*", "", s_clean)
            depth += s_clean.count("{") - s_clean.count("}")
            if depth == 0 and k >= brace_line:
                end = k + 1
                break
        if end is not None:
            return (start, end)
    return None


def find_enclosing_func_header(lines: List[str], target_idx: int, decl_lines: int = 50) -> Optional[Tuple[int, int]]:
    """
    Given a 0-based line index inside a function, walk backward to find its
    top-level opening '{' at column 0 and capture the signature + local declarations.
    """
    open_brace = None
    for i in range(target_idx, -1, -1):
        if lines[i].startswith("{"):
            open_brace = i
            break
    if open_brace is None:
        return None
    sig_start = open_brace
    for i in range(open_brace - 1, max(-1, open_brace - 15), -1):
        s = lines[i].strip()
        if not s or s.startswith(("*/", "==", "/*")) or s.endswith(("}", ";")):
            break
        sig_start = i
    return (sig_start, min(len(lines), open_brace + decl_lines))


def emit_dedup_blocks(
    title: str,
    rel_path: str,
    per_tree_blocks: Dict[str, Optional[Tuple[int, List[str]]]],
) -> str:
    out = [f"### {title}"]
    seen: Dict[str, Tuple[str, int, int]] = {}
    for t in TREES:
        item = per_tree_blocks.get(t)
        if item is None:
            out.append(f"[NOT FOUND] {t}:{rel_path}")
            continue
        start_1, blk = item
        end_1 = start_1 + len(blk) - 1
        h = sha8("\n".join(blk))
        if h in seen:
            ref_t, ref_s, ref_e = seen[h]
            off = start_1 - ref_s
            out.append(
                f"[IDENTICAL] {t}:{rel_path} L{start_1}-L{end_1} sha8={h} "
                f"(== {ref_t} L{ref_s}-L{ref_e}, offset={off:+d})"
            )
        else:
            seen[h] = (t, start_1, end_1)
            out.append(f"[UNIQUE] {t}:{rel_path} L{start_1}-L{end_1} sha8={h}")
            out.append(fmt_numbered(blk, start_1))
    return "\n".join(out)


def emit_udiff(
    roots: Dict[str, Path],
    rel_path: str,
    t_a: str,
    t_b: str,
    max_lines: int = 500,
    hunk_filter_re: Optional[str] = None,
) -> str:
    header = f"### UDIFF: {rel_path} ({t_a} -> {t_b})"
    la = read_lines(roots[t_a] / rel_path)
    lb = read_lines(roots[t_b] / rel_path)
    if la is None or lb is None:
        return f"{header}\n[MISSING FILE] {t_a}={la is not None}, {t_b}={lb is not None}"
    diff_lines = list(
        difflib.unified_diff(
            la, lb, fromfile=f"{t_a}/{rel_path}", tofile=f"{t_b}/{rel_path}", lineterm="", n=3
        )
    )
    if not diff_lines:
        return f"{header}\n[IDENTICAL]"
    if hunk_filter_re:
        pat = re.compile(hunk_filter_re)
        filtered = diff_lines[:2]
        cur_hunk: List[str] = []
        matched = 0
        for ln in diff_lines[2:]:
            if ln.startswith("@@ "):
                if cur_hunk and any(pat.search(x) for x in cur_hunk):
                    filtered.extend(cur_hunk)
                    matched += 1
                cur_hunk = [ln]
            else:
                cur_hunk.append(ln)
        if cur_hunk and any(pat.search(x) for x in cur_hunk):
            filtered.extend(cur_hunk)
            matched += 1
        if matched == 0:
            return f"{header} (filtered /{hunk_filter_re}/)\n[NO MATCHING HUNKS]"
        diff_lines = filtered
        header += f" (filtered /{hunk_filter_re}/, {matched} hunks)"
    if len(diff_lines) > max_lines:
        kept = diff_lines[:max_lines]
        kept.append(f"[TRUNCATED: {len(diff_lines)} total diff lines > cap {max_lines}]")
        diff_lines = kept
    return header + "\n" + "\n".join(diff_lines)


def emit_func_across_trees(roots: Dict[str, Path], rel_path: str, func_name: str) -> str:
    per_tree: Dict[str, Optional[Tuple[int, List[str]]]] = {}
    for t in TREES:
        lines = read_lines(roots[t] / rel_path)
        if lines is None:
            per_tree[t] = None
            continue
        span = find_func_span(lines, func_name)
        per_tree[t] = (span[0] + 1, lines[span[0]:span[1]]) if span else None
    return emit_dedup_blocks(f"FUNC: {rel_path} :: {func_name}", rel_path, per_tree)


def emit_func_diff(roots: Dict[str, Path], rel_path: str, func_name: str, t_a: str, t_b: str) -> str:
    header = f"### FUNC_UDIFF: {rel_path} :: {func_name} ({t_a} -> {t_b})"
    la = read_lines(roots[t_a] / rel_path)
    lb = read_lines(roots[t_b] / rel_path)
    if la is None or lb is None:
        return f"{header}\n[MISSING FILE]"
    sa = find_func_span(la, func_name)
    sb = find_func_span(lb, func_name)
    if sa is None or sb is None:
        return f"{header}\n[NOT FOUND] {t_a}={sa is not None}, {t_b}={sb is not None}"
    d = list(difflib.unified_diff(
        la[sa[0]:sa[1]],
        lb[sb[0]:sb[1]],
        fromfile=f"{t_a}/{rel_path}:{func_name} (L{sa[0]+1})",
        tofile=f"{t_b}/{rel_path}:{func_name} (L{sb[0]+1})",
        lineterm="",
        n=3,
    ))
    if not d:
        return f"{header}\n[IDENTICAL]"
    return header + "\n" + "\n".join(d)


def emit_defrag_caller_headers(roots: Dict[str, Path], rel_path: str, occ: int, label: str) -> str:
    per_tree: Dict[str, Optional[Tuple[int, List[str]]]] = {}
    pat = re.compile(r"\bde_fragment_data_pkt\s*\(")
    for t in TREES:
        lines = read_lines(roots[t] / rel_path)
        if lines is None:
            per_tree[t] = None
            continue
        hits = [
            i for i, ln in enumerate(lines)
            if pat.search(ln) and not ln.strip().startswith(("*", "//", "/*"))
        ]
        if occ >= len(hits):
            per_tree[t] = None
            continue
        span = find_enclosing_func_header(lines, hits[occ], decl_lines=50)
        per_tree[t] = (span[0] + 1, lines[span[0]:span[1]]) if span else None
    return emit_dedup_blocks(f"CALLER_HEADER: {rel_path} :: {label} (occ={occ})", rel_path, per_tree)


def find_typedef_struct_blocks(root: Path, sub_dir: str, type_names: List[str]) -> str:
    out = [f"### STRUCT_DEFS: {root.parent.name}/{root.name}:{sub_dir} :: {', '.join(type_names)}"]
    base = root / sub_dir
    if not base.is_dir():
        out.append("[DIR NOT FOUND]")
        return "\n".join(out)
    files = sorted(p for p in base.rglob("*.h") if p.is_file())
    for tname in type_names:
        close_re = re.compile(rf"}}\s*(?:GNU_PACKED\s+)?(?:[A-Za-z0-9_*,\s]*\b)?{re.escape(tname)}\b[^;]*;")
        found_any = False
        for fp in files:
            lines = read_lines(fp)
            if not lines:
                continue
            for idx, ln in enumerate(lines):
                if not close_re.search(ln):
                    continue
                depth = 0
                start = None
                for k in range(idx, max(-1, idx - 160), -1):
                    s = re.sub(r"/\*.*?\*/", "", lines[k])
                    s = re.sub(r"//.*", "", s)
                    depth += s.count("}") - s.count("{")
                    if depth <= 0 and ("typedef" in s or "struct" in s):
                        start = k
                        break
                if start is not None:
                    rel = fp.relative_to(root).as_posix()
                    out.append(f"[DEF {tname}] {rel} L{start+1}-L{idx+1}")
                    out.append(fmt_numbered(lines[start:idx+1], start + 1))
                    found_any = True
                    break
            if found_any:
                break
        if not found_any:
            out.append(f"[DEF {tname}] [NOT FOUND]")
    return "\n".join(out)


def grep_tree(root: Path, sub_dir: str, pattern: str, ctx: int = 2, max_hits: int = 35) -> str:
    out = [f"### GREP: {sub_dir} | /{pattern}/ (ctx={ctx})"]
    base = root / sub_dir
    if not base.is_dir():
        return out[0] + "\n[DIR NOT FOUND]"
    pat = re.compile(pattern)
    hits = 0
    for fp in sorted(base.rglob("*")):
        if not fp.is_file() or fp.suffix not in (".c", ".h"):
            continue
        lines = read_lines(fp)
        if not lines:
            continue
        rel = fp.relative_to(root).as_posix()
        for i, ln in enumerate(lines):
            if pat.search(ln):
                hits += 1
                if hits > max_hits:
                    out.append(f"[TRUNCATED: > {max_hits} hits]")
                    return "\n".join(out)
                lo = max(0, i - ctx)
                hi = min(len(lines), i + ctx + 1)
                out.append(f"[HIT #{hits}] {rel} L{lo+1}-L{hi}")
                out.append(fmt_numbered(lines[lo:hi], lo + 1))
    if hits == 0:
        out.append("[NO HITS]")
    return "\n".join(out)


def write_chunked(out_dir: Path, sections: List[str]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob(f"{OUT_PREFIX}_p*of*.txt"):
        old.unlink()

    full_lines = ("\n\n".join(sections) + "\n").splitlines(keepends=True)
    parts: List[List[str]] = []
    cur: List[str] = []
    cur_bytes = 0
    for ln in full_lines:
        b = len(ln.encode("utf-8"))
        if cur and (cur_bytes + b) > MAX_PART_BYTES:
            parts.append(cur)
            cur = [ln]
            cur_bytes = b
        else:
            cur.append(ln)
            cur_bytes += b
    if cur:
        parts.append(cur)

    total = len(parts)
    guide_lines = [f"=== {OUT_PREFIX} UPLOAD GUIDE (TOTAL PARTS: {total}) ==="]
    for idx, plines in enumerate(parts, start=1):
        body = "".join(plines)
        body_bytes = len(body.encode("utf-8"))
        body_lines = len(plines)
        h = sha8(body)
        fname = f"{OUT_PREFIX}_p{idx}of{total}.txt"
        header = (
            f"=== FILE: {fname} | PART {idx}/{total} | "
            f"BODY_LINES: {body_lines} | BODY_BYTES: {body_bytes} ===\n\n"
        )
        footer = f"\n=== EOF: {fname} | SHA256_8: {h} ===\n"
        final_text = header + body + footer
        (out_dir / fname).write_text(final_text, encoding="utf-8")
        guide_lines.append(
            f"  [{idx}/{total}] {fname} | lines={body_lines} | bytes={len(final_text.encode('utf-8'))} | sha8={h}"
        )

    guide_text = "\n".join(guide_lines) + "\n"
    (out_dir / f"{OUT_PREFIX}_UPLOAD_GUIDE.txt").write_text(guide_text, encoding="utf-8")
    print(guide_text)


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract final M4B/M6 closure data across 6 mt_wifi trees.")
    ap.add_argument("--out-dir", required=True)
    for t in TREES:
        ap.add_argument(f"--{t}", required=True)
    args = ap.parse_args()

    roots: Dict[str, Path] = {}
    s0 = ["=== [S0] DISCOVERED TREE ROOTS ==="]
    for t in TREES:
        r = resolve_tree_root(getattr(args, t))
        roots[t] = r
        ok = (r / "embedded").is_dir()
        s0.append(f"  {t}: {r} (embedded={'OK' if ok else 'MISSING'})")
        if not ok:
            print(f"ERROR: {t} missing embedded/ under {r}", file=sys.stderr)
            return 2

    sections: List[str] = ["\n".join(s0)]

    # [S1] M4 PART B — DEFRAG ATOMIC BUNDLE
    sections.append("=== [S1] M4 PART B: DEFRAG ATOMIC BUNDLE (cmm_data + ap_data + sta_data + rtmp.h) ===")
    sections.append(emit_func_across_trees(roots, "embedded/common/cmm_data.c", "de_fragment_data_pkt"))
    sections.append(emit_func_diff(roots, "embedded/common/cmm_data.c", "de_fragment_data_pkt", "h72", "h73"))
    sections.append(emit_func_diff(roots, "embedded/common/cmm_data.c", "de_fragment_data_pkt", "h73", "c73"))
    sections.append(
        emit_udiff(
            roots,
            "embedded/common/cmm_data.c",
            "h73",
            "c73",
            max_lines=400,
            hunk_filter_re=r"Frag|de_fragment|FRAG_ATTACK|LastPN|sec_mode|fRX_CM",
        )
    )
    sections.append(emit_defrag_caller_headers(roots, "embedded/ap/ap_data.c", 0, "AP_DEFRAG_CALLER_1_HDR"))
    sections.append(emit_defrag_caller_headers(roots, "embedded/ap/ap_data.c", 1, "AP_DEFRAG_CALLER_2_HDR"))
    sections.append(emit_defrag_caller_headers(roots, "embedded/sta/sta_data.c", 0, "STA_DEFRAG_CALLER_1_HDR"))
    sections.append(emit_defrag_caller_headers(roots, "embedded/sta/sta_data.c", 1, "STA_DEFRAG_CALLER_2_HDR"))
    sections.append(emit_udiff(roots, "embedded/sta/sta_data.c", "h73", "c73", max_lines=300))
    sections.append(
        emit_udiff(
            roots,
            "embedded/include/rtmp.h",
            "h73",
            "c73",
            max_lines=200,
            hunk_filter_re=r"FRAGMENT_FRAME|pFragPacket|de_fragment|FRAG_ATTACK",
        )
    )
    sections.append(find_typedef_struct_blocks(roots["c73"], "embedded/include", ["FRAGMENT_FRAME"]))

    # [S2] M6 — ap_ftkd.c CROSS-TREE DIFFS & STRUCTS
    sections.append("=== [S2] M6: ap_ftkd.c CROSS-TREE DIFFS & KDP STRUCT DEFINITIONS ===")
    sections.append(emit_udiff(roots, "embedded/ap/ap_ftkd.c", "h72", "h73", max_lines=350))
    sections.append(emit_udiff(roots, "embedded/ap/ap_ftkd.c", "h73", "c73", max_lines=350))
    sections.append(
        find_typedef_struct_blocks(
            roots["h73"],
            "embedded/include",
            ["FT_KDP_SIGNAL", "FT_KDP_EVT_HEADER", "RT_SIGNAL_STRUC", "FT_FTIE_INFO", "FT_INFO"],
        )
    )

    # [S3] M6 — ft.c EXACT FT_ReqActionParse/FT_FillFtIeInfo + REMAINING 4 FUNCTIONS & RIC AUDIT
    sections.append("=== [S3] M6: ft.c EXACT ANCHORS + REMAINING 4 FUNCTIONS & RIC AUDIT ===")
    sections.append(emit_func_across_trees(roots, "embedded/common/ft.c", "FT_ReqActionParse"))
    sections.append(emit_func_across_trees(roots, "embedded/common/ft.c", "FT_FillFtIeInfo"))
    sections.append(emit_func_across_trees(roots, "embedded/common/ft.c", "FT_AuthConfirmHandler"))
    sections.append(emit_func_across_trees(roots, "embedded/common/ft.c", "FT_AssocReqHandler"))
    sections.append(emit_func_across_trees(roots, "embedded/common/ft.c", "FT_FTIeParse"))
    sections.append(emit_func_across_trees(roots, "embedded/common/ft.c", "FT_ExtractGTKSubIe"))
    sections.append(grep_tree(roots["h73"], "embedded", r"\bFT_RIC_[A-Za-z0-9_]+\s*\(", ctx=1, max_hits=30))

    write_chunked(Path(args.out_dir), sections)
    return 0


if __name__ == "__main__":
    sys.exit(main())
