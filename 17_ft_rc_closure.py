#!/usr/bin/env python3
"""
17_ft_rc_closure.py
Extract FT RIC (embedded/common/ft_rc.c) cross-tree hashes, unified diffs,
RIC struct definitions, FT_AuthConfirmHandler / FT_RIC_* callers, and full
line-numbered ft_rc.c source for 0-fuzz audit & patch closure.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple


TREE_ORDER = ("h72", "y72", "c72", "h73", "y73", "c73")
DEFAULT_MAX_BYTES = 38500
PREFIX = "17_ft_rc_closure"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_text_lines(path: Path) -> List[str]:
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def format_udiff(
    a_lines: List[str],
    b_lines: List[str],
    a_label: str,
    b_label: str,
    context: int = 3,
) -> str:
    diff = list(
        difflib.unified_diff(
            a_lines,
            b_lines,
            fromfile=a_label,
            tofile=b_label,
            n=context,
            lineterm="",
        )
    )
    if not diff:
        return "[IDENTICAL]"
    return "\n".join(diff)


def grep_context_in_file(
    path: Path,
    rel_label: str,
    pattern: re.Pattern[str],
    ctx: int,
    max_hits: int = 80,
) -> Tuple[List[str], int, bool]:
    lines = read_text_lines(path)
    match_idxs = [idx for idx, line in enumerate(lines) if pattern.search(line)]
    if not match_idxs:
        return [], 0, False

    truncated = len(match_idxs) > max_hits
    match_idxs = match_idxs[:max_hits]

    ranges: List[Tuple[int, int]] = []
    for idx in match_idxs:
        start = max(0, idx - ctx)
        end = min(len(lines) - 1, idx + ctx)
        if ranges and start <= ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], max(ranges[-1][1], end))
        else:
            ranges.append((start, end))

    out: List[str] = []
    for r_idx, (start, end) in enumerate(ranges, 1):
        out.append(f"[HIT #{r_idx}] {rel_label} L{start + 1}-L{end + 1}")
        for ln in range(start, end + 1):
            marker = ">" if pattern.search(lines[ln]) else " "
            out.append(f"{marker}{ln + 1:5d}: {lines[ln]}")
    return out, len(match_idxs), truncated


def grep_tree(
    root: Path,
    subdir: str,
    pattern: re.Pattern[str],
    ctx: int,
    max_hits: int = 80,
    exts: Tuple[str, ...] = (".c", ".h"),
) -> List[str]:
    base = root / subdir
    if not base.exists():
        return [f"[MISSING DIR] {base}"]

    out: List[str] = []
    total_hits = 0
    truncated_any = False

    files = sorted(
        p for p in base.rglob("*") if p.is_file() and p.suffix.lower() in exts
    )
    for fpath in files:
        if total_hits >= max_hits:
            truncated_any = True
            break
        rel = fpath.relative_to(root).as_posix()
        remaining = max_hits - total_hits
        blocks, hits, trunc = grep_context_in_file(
            fpath, rel, pattern, ctx=ctx, max_hits=remaining
        )
        if hits:
            out.extend(blocks)
            total_hits += hits
            if trunc:
                truncated_any = True

    if not out:
        return ["[NO HITS]"]
    if truncated_any:
        out.append(f"[TRUNCATED: > {max_hits} hits]")
    return out


def extract_c_symbols(
    path: Path, rel_label: str, symbols: List[str], ctx: int = 15
) -> List[str]:
    if not path.is_file():
        return [f"[MISSING FILE] {rel_label}"]
    out: List[str] = []
    for sym in symbols:
        pat = re.compile(rf"\b{re.escape(sym)}\b")
        blocks, hits, _ = grep_context_in_file(
            path, rel_label, pat, ctx=ctx, max_hits=10
        )
        out.append(f"### SYMBOL: {rel_label} :: {sym} (hits={hits})")
        if blocks:
            out.extend(blocks)
        else:
            out.append("[NOT FOUND]")
        out.append("")
    return out


def split_body_into_parts(body_text: str, max_bytes: int) -> List[str]:
    lines = body_text.splitlines(keepends=True)
    parts: List[str] = []
    buf: List[str] = []
    buf_bytes = 0
    limit = max(4096, max_bytes - 256)

    for line in lines:
        lb = len(line.encode("utf-8"))
        if buf and (buf_bytes + lb > limit):
            parts.append("".join(buf))
            buf = [line]
            buf_bytes = lb
        else:
            buf.append(line)
            buf_bytes += lb

    if buf or not parts:
        parts.append("".join(buf))
    return parts


def write_parts(
    out_dir: Path, body_text: str, max_bytes: int
) -> List[Tuple[str, int, int, str]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob(f"{PREFIX}_p*of*.txt"):
        old.unlink()

    raw_parts = split_body_into_parts(body_text, max_bytes)
    total = len(raw_parts)
    manifest: List[Tuple[str, int, int, str]] = []

    for idx, content in enumerate(raw_parts, 1):
        fname = f"{PREFIX}_p{idx}of{total}.txt"
        body_clean = content.rstrip("\n") + "\n"
        body_lines = body_clean.count("\n")
        body_bytes = len(body_clean.encode("utf-8"))
        sha8 = sha256_hex(body_clean.encode("utf-8"))[:8]
        header = (
            f"=== FILE: {fname} | PART {idx}/{total} | "
            f"BODY_LINES: {body_lines} | BODY_BYTES: {body_bytes} ===\n\n"
        )
        footer = f"\n=== EOF: {fname} | SHA256_8: {sha8} ===\n"
        full_text = header + body_clean + footer
        fpath = out_dir / fname
        fpath.write_text(full_text, encoding="utf-8")
        total_lines = full_text.count("\n")
        total_bytes = fpath.stat().st_size
        full_sha8 = sha256_hex(fpath.read_bytes())[:8]
        manifest.append((fname, total_lines, total_bytes, full_sha8))

    guide_lines = [f"=== {PREFIX} UPLOAD GUIDE (TOTAL PARTS: {total}) ==="]
    for i, (fname, tlines, tbytes, fsha8) in enumerate(manifest, 1):
        guide_lines.append(
            f"  [{i}/{total}] {fname} | lines={tlines} | bytes={tbytes} | sha8={fsha8}"
        )
    guide_text = "\n".join(guide_lines) + "\n"
    (out_dir / f"{PREFIX}_UPLOAD_GUIDE.txt").write_text(guide_text, encoding="utf-8")
    print(guide_text, end="")
    return manifest


def build_report(trees: Dict[str, Path]) -> str:
    sections: List[str] = []

    # [S0] Tree roots
    s0 = ["=== [S0] DISCOVERED TREE ROOTS ==="]
    for name in TREE_ORDER:
        root = trees[name]
        emb_ok = "OK" if (root / "embedded").is_dir() else "MISSING"
        s0.append(f"  {name}: {root.resolve()} (embedded={emb_ok})")
    sections.append("\n".join(s0))

    # [S1] ft_rc.c SHA256 across 6 trees & cross-tree diffs
    rel_ft_rc = "embedded/common/ft_rc.c"
    s1 = ["=== [S1] ft_rc.c SHA256 ACROSS 6 TREES & CROSS-TREE DIFFS ==="]
    ft_rc_lines: Dict[str, Optional[List[str]]] = {}
    ft_rc_sha: Dict[str, Optional[str]] = {}

    for name in TREE_ORDER:
        fpath = trees[name] / rel_ft_rc
        if fpath.is_file():
            raw = fpath.read_bytes()
            digest = sha256_hex(raw)
            lines = raw.decode("utf-8", errors="replace").splitlines()
            ft_rc_lines[name] = lines
            ft_rc_sha[name] = digest
            s1.append(
                f"  {name}: {digest}  (sha8={digest[:8]}, lines={len(lines)}, bytes={len(raw)})  {rel_ft_rc}"
            )
        else:
            ft_rc_lines[name] = None
            ft_rc_sha[name] = None
            s1.append(f"  {name}: [MISSING] {fpath}")

    for a, b in (("h72", "h73"), ("h73", "c73"), ("h72", "y72"), ("h72", "c72"), ("h73", "y73")):
        s1.append("")
        s1.append(f"### UDIFF: {rel_ft_rc} ({a} -> {b})")
        la, lb = ft_rc_lines[a], ft_rc_lines[b]
        if la is None or lb is None:
            s1.append("[MISSING FILE]")
        elif ft_rc_sha[a] == ft_rc_sha[b]:
            s1.append("[IDENTICAL]")
        else:
            s1.append(format_udiff(la, lb, f"{a}/{rel_ft_rc}", f"{b}/{rel_ft_rc}"))
    sections.append("\n".join(s1))

    # [S2] FT_RIC_INFO & related struct definitions
    h73 = trees["h73"]
    s2 = ["=== [S2] FT_RIC_INFO & RELATED STRUCT DEFINITIONS (h73) ==="]
    ft_cmm_rel = "embedded/include/ft_cmm.h"
    ft_h_rel = "embedded/include/ft.h"

    s2.extend(
        extract_c_symbols(
            h73 / ft_cmm_rel,
            ft_cmm_rel,
            ["FT_RIC_INFO", "MAX_RICIES_LEN", "FT_RIC_STATUS", "FT_ELMT_HDR"],
            ctx=15,
        )
    )
    s2.extend(
        extract_c_symbols(
            h73 / ft_h_rel,
            ft_h_rel,
            ["FT_RIC_ResourceRequestHandle", "FT_RDIE", "IE_FT_RIC_DATA"],
            ctx=10,
        )
    )

    for hdr_rel in (ft_cmm_rel, ft_h_rel):
        for a, b in (("h72", "h73"), ("h73", "c73")):
            pa, pb = trees[a] / hdr_rel, trees[b] / hdr_rel
            s2.append(f"### UDIFF (RIC-filtered): {hdr_rel} ({a} -> {b})")
            if not pa.is_file() or not pb.is_file():
                s2.append("[MISSING FILE]")
                continue
            la, lb = read_text_lines(pa), read_text_lines(pb)
            if la == lb:
                s2.append("[IDENTICAL]")
            else:
                full_diff = format_udiff(la, lb, f"{a}/{hdr_rel}", f"{b}/{hdr_rel}")
                if re.search(r"RIC|RDIE|TSPEC|FT_INFO|FT_FTIE", full_diff, re.IGNORECASE):
                    s2.append(full_diff)
                else:
                    s2.append("[NO RIC-RELATED DIFF]")
    sections.append("\n".join(s2))

    # [S3] Callers of FT_AuthConfirmHandler & FT_RIC_Resource*
    s3 = ["=== [S3] CALLERS: FT_AuthConfirmHandler & FT_RIC_Resource* (h73) ==="]
    s3.append("### GREP: embedded | /FT_AuthConfirmHandler\\s*\\(/ (ctx=20)")
    s3.extend(
        grep_tree(
            h73,
            "embedded",
            re.compile(r"\bFT_AuthConfirmHandler\s*\("),
            ctx=20,
            max_hits=30,
        )
    )
    s3.append("")
    s3.append("### GREP: embedded | /FT_RIC_Resource(Request|Response)Handle\\s*\\(/ (ctx=15)")
    s3.extend(
        grep_tree(
            h73,
            "embedded",
            re.compile(r"\bFT_RIC_Resource(?:Request|Response)Handle\s*\("),
            ctx=15,
            max_hits=30,
        )
    )
    sections.append("\n".join(s3))

    # [S4] h73 ft_rc.c FULL (with line numbers)
    s4 = ["=== [S4] h73 embedded/common/ft_rc.c FULL (WITH LINE NUMBERS) ==="]
    h73_lines = ft_rc_lines["h73"]
    if h73_lines is None:
        s4.append(f"[MISSING FILE] {h73 / rel_ft_rc}")
    else:
        s4.append(
            f"[FULL] h73:{rel_ft_rc} L1-L{len(h73_lines)} sha8={ft_rc_sha['h73'][:8]}"
        )
        for idx, line in enumerate(h73_lines, 1):
            s4.append(f"{idx:5d}: {line}")
    sections.append("\n".join(s4))

    return "\n\n".join(sections) + "\n"


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Extract Step 17 FT RIC closure bundle.")
    ap.add_argument("--out-dir", required=True, help="Output directory (e.g. out_17)")
    for name in TREE_ORDER:
        ap.add_argument(f"--{name}", required=True, help=f"Path to {name} mt_wifi root")
    ap.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help=f"Max bytes per split output file (default: {DEFAULT_MAX_BYTES})",
    )
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    trees = {name: Path(getattr(args, name)) for name in TREE_ORDER}
    report = build_report(trees)
    write_parts(Path(args.out_dir), report, args.max_bytes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
