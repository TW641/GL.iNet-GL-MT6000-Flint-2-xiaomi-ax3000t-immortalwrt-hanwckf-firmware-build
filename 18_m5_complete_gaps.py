#!/usr/bin/env python3
"""
18_m5_complete_gaps.py
Extract all missing M5-only code contexts, full unified diffs, and cross-tree
caller maps from the 6 patched mt_wifi trees (h72/y72/c72/h73/y73/c73) so M5
patches can be generated with 100% accuracy and 0-fuzz without touching M4/M6/M7.
"""

import argparse
import difflib
import hashlib
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

TREES = ["h72", "y72", "c72", "h73", "y73", "c73"]

M5_FILES = [
    "embedded/security/cmm_wpa.c",
    "embedded/include/security/sec_cmm.h",
    "embedded/include/security/wpa_cmm.h",
    "embedded/include/ap_sec.h",
    "embedded/security/owe.c",
    "embedded/include/security/owe_cmm.h",
    "embedded/include/mlme.h",
    "embedded/security/ecc.c",
    "embedded/security/sae.c",
    "embedded/mgmt/mgmt_entrytb.c",
    "embedded/ap/ap_sec.c",
    "embedded/include/oid.h",
    "embedded/security/cmm_sec.c",
    "embedded/common/cmm_info_element.c",
    "embedded/fsm/ap_mgmt_assoc.c",
    "embedded/fsm/ap_mgmt_auth.c",
    "embedded/fsm/sta_mgmt_assoc.c",
    "embedded/sta/sanity.c",
]

GREP_SYMBOLS = [
    "WPACheckAKM",
    "owe_pmkid_ecdh_process",
    "RTMPAddPMKIDCache",
    "is_rsne_pmkid_cache_match",
    "store_pmkid_cache_in_sec_config",
    "is_pmkid_cache_in_sec_config",
    "delete_saeinstance_entry",
    "set_sae_instance_removable",
    "crypto_memneq",
    "memzero_explicit",
    "crypto/utils.h",
    "sae_authenticated",
    "sae_pmkid",
    "->is_sae",
    "owe_rsp",
    "parse_rsnxe_ie",
]


def sha8_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:8]


def sha8_text(text: str) -> str:
    return sha8_bytes(text.encode("utf-8", errors="replace"))


def read_lines(root: Path, rel: str) -> Optional[List[str]]:
    p = root / rel
    if not p.is_file():
        return None
    with p.open("r", encoding="utf-8", errors="replace") as f:
        return f.read().splitlines()


def file_sha8(root: Path, rel: str) -> str:
    p = root / rel
    if not p.is_file():
        return "MISSING"
    return sha8_bytes(p.read_bytes())


def format_numbered(lines: List[str], start_1: int, end_1: int) -> Tuple[str, str]:
    s = max(1, start_1)
    e = min(len(lines), end_1)
    chunk = lines[s - 1 : e]
    raw = "\n".join(chunk)
    numbered = "\n".join(f"{i:5d}: {lines[i - 1]}" for i in range(s, e + 1))
    return raw, numbered


def emit_dedup_windows(
    out: List[str],
    title: str,
    rel: str,
    roots: Dict[str, Path],
    finder,
):
    out.append(f"\n### {title}")
    seen: Dict[str, Tuple[str, int, int]] = {}
    for t in TREES:
        lines = read_lines(roots[t], rel)
        if lines is None:
            out.append(f"[{t}] {rel}: FILE_NOT_FOUND")
            continue
        spans = finder(lines, t)
        if not spans:
            out.append(f"[{t}] {rel}: NOT_FOUND")
            continue
        for (s, e) in spans:
            s = max(1, s)
            e = min(len(lines), e)
            raw, numbered = format_numbered(lines, s, e)
            h = sha8_text(raw)
            if h in seen:
                ref_t, ref_s, ref_e = seen[h]
                off = s - ref_s
                sign = "+" if off >= 0 else ""
                out.append(
                    f"[IDENTICAL] {t}:{rel} L{s}-L{e} sha8={h} "
                    f"(== {ref_t}:{rel} L{ref_s}-L{ref_e}, offset={sign}{off})"
                )
            else:
                seen[h] = (t, s, e)
                out.append(f"[UNIQUE] {t}:{rel} L{s}-L{e} sha8={h}")
                out.append(numbered)


def find_c_function(lines: List[str], func_name: str, max_lines: int = 350) -> List[Tuple[int, int]]:
    """Locate C function definition by name and expand via brace matching."""
    pat = re.compile(rf"\b{re.escape(func_name)}\s*\(")
    n = len(lines)
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not pat.search(line):
            continue
        if stripped.startswith(("//", "*", "/*", "return ", "if ", "if(", "else", "while", "for", "#")):
            continue
        brace_line = None
        semi_before_brace = False
        for j in range(i, min(n, i + 18)):
            code = lines[j].split("//", 1)[0]
            if "{" in code:
                if ";" in code and code.index(";") < code.index("{"):
                    semi_before_brace = True
                else:
                    brace_line = j
                break
            if ";" in code:
                semi_before_brace = True
                break
        if semi_before_brace or brace_line is None:
            continue
        start = i
        for b in range(i - 1, max(-1, i - 4), -1):
            sb = lines[b].strip()
            if sb == "" or sb.endswith((";", "}", "*/")) or sb.startswith("#"):
                break
            start = b
        depth = 0
        end = min(n - 1, brace_line + max_lines)
        in_block_comment = False
        for k in range(brace_line, min(n, brace_line + max_lines + 1)):
            lk = lines[k]
            idx = 0
            in_str = False
            str_ch = ""
            while idx < len(lk):
                ch = lk[idx]
                nxt = lk[idx + 1] if idx + 1 < len(lk) else ""
                if in_block_comment:
                    if ch == "*" and nxt == "/":
                        in_block_comment = False
                        idx += 2
                        continue
                    idx += 1
                    continue
                if in_str:
                    if ch == "\\":
                        idx += 2
                        continue
                    if ch == str_ch:
                        in_str = False
                    idx += 1
                    continue
                if ch == "/" and nxt == "/":
                    break
                if ch == "/" and nxt == "*":
                    in_block_comment = True
                    idx += 2
                    continue
                if ch in ('"', "'"):
                    in_str = True
                    str_ch = ch
                    idx += 1
                    continue
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end = k
                        return [(max(1, start + 1 - 2), min(n, end + 1 + 2))]
                idx += 1
        return [(max(1, start + 1 - 2), min(n, end + 1))]
    return []


def find_enclosing_c_function(lines: List[str], target_idx_0: int, max_lines: int = 320) -> Tuple[int, int]:
    """Given a 0-based line index inside a function, find the enclosing function."""
    n = len(lines)
    brace_line = None
    for i in range(target_idx_0, max(-1, target_idx_0 - max_lines), -1):
        if lines[i].startswith("{"):
            brace_line = i
            break
    if brace_line is None:
        return (max(1, target_idx_0 + 1 - 40), min(n, target_idx_0 + 1 + 40))
    start = brace_line
    for b in range(brace_line - 1, max(-1, brace_line - 15), -1):
        sb = lines[b].strip()
        if sb == "" or sb.endswith((";", "}", "*/")) or sb.startswith("#"):
            break
        start = b
    end = min(n - 1, target_idx_0 + 80)
    for k in range(brace_line + 1, min(n, brace_line + max_lines + 50)):
        if lines[k].startswith("}"):
            end = k
            break
    return (max(1, start + 1 - 1), min(n, end + 1 + 1))


def merge_spans(spans: List[Tuple[int, int]], gap: int = 10) -> List[Tuple[int, int]]:
    if not spans:
        return []
    spans = sorted(spans)
    merged = [spans[0]]
    for s, e in spans[1:]:
        ps, pe = merged[-1]
        if s <= pe + gap:
            merged[-1] = (ps, max(pe, e))
        else:
            merged.append((s, e))
    return merged


def find_regex_windows(
    lines: List[str],
    pattern: str,
    before: int = 15,
    after: int = 25,
    merge_gap: int = 12,
    max_hits: int = 12,
) -> List[Tuple[int, int]]:
    rx = re.compile(pattern)
    spans: List[Tuple[int, int]] = []
    for i, line in enumerate(lines):
        if rx.search(line):
            spans.append((max(1, i + 1 - before), min(len(lines), i + 1 + after)))
            if len(spans) >= max_hits:
                break
    return merge_spans(spans, merge_gap)


def find_struct_block(lines: List[str], pattern: str, max_lines: int = 120) -> List[Tuple[int, int]]:
    rx = re.compile(pattern)
    n = len(lines)
    for i, line in enumerate(lines):
        if rx.search(line):
            depth = 0
            started = False
            for k in range(i, min(n, i + max_lines)):
                for ch in lines[k]:
                    if ch == "{":
                        depth += 1
                        started = True
                    elif ch == "}":
                        depth -= 1
                if started and depth <= 0 and ";" in lines[k]:
                    return [(max(1, i + 1 - 2), min(n, k + 1 + 2))]
            return [(max(1, i + 1 - 2), min(n, i + 1 + 40))]
    return []


def emit_udiff(
    out: List[str],
    title: str,
    rel: str,
    roots: Dict[str, Path],
    t_a: str,
    t_b: str,
    context: int = 5,
):
    out.append(f"\n### UDIFF {t_a} -> {t_b}: {rel} ({title})")
    la = read_lines(roots[t_a], rel)
    lb = read_lines(roots[t_b], rel)
    if la is None or lb is None:
        out.append(f"[MISSING] {t_a}={la is not None}, {t_b}={lb is not None}")
        return
    if la == lb:
        out.append(f"[IDENTICAL] {t_a} == {t_b} ({len(la)} lines, sha8={file_sha8(roots[t_a], rel)})")
        return
    diff = list(
        difflib.unified_diff(
            la,
            lb,
            fromfile=f"{t_a}/{rel}",
            tofile=f"{t_b}/{rel}",
            n=context,
            lineterm="",
        )
    )
    out.append(f"[DIFF_LINES={len(diff)}]")
    out.extend(diff)


def grep_tree(root: Path, symbols: List[str]) -> Dict[str, List[str]]:
    res: Dict[str, List[str]] = {s: [] for s in symbols}
    emb = root / "embedded"
    if not emb.is_dir():
        return res
    for dirpath, _, filenames in os.walk(emb):
        for fn in sorted(filenames):
            if not fn.endswith((".c", ".h")):
                continue
            full = Path(dirpath) / fn
            rel = full.relative_to(root).as_posix()
            try:
                text = full.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for sym in symbols:
                if sym in text:
                    for idx, line in enumerate(text.splitlines(), 1):
                        if sym in line:
                            res[sym].append(f"{rel}:{idx}: {line.strip()}")
    return res


def write_chunked(
    out_dir: Path, prefix: str, lines: List[str], max_bytes: int = 26000
) -> List[Tuple[str, int, int, str]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    chunks: List[List[str]] = []
    cur: List[str] = []
    cur_bytes = 0
    for line in lines:
        b = len((line + "\n").encode("utf-8", errors="replace"))
        if cur and cur_bytes + b > max_bytes:
            chunks.append(cur)
            cur = [line]
            cur_bytes = b
        else:
            cur.append(line)
            cur_bytes += b
    if cur:
        chunks.append(cur)

    total = len(chunks)
    manifest = []
    for idx, ch in enumerate(chunks, 1):
        fname = f"{prefix}_p{idx}of{total}.txt"
        body = "\n".join(ch) + "\n"
        h = sha8_text(body)
        header = f"=== FILE: {fname} | PART {idx}/{total} | BODY_LINES: {len(ch)} ===\n"
        footer = f"=== EOF: {fname} | SHA256_8: {h} ===\n"
        full_text = header + body + footer
        (out_dir / fname).write_text(full_text, encoding="utf-8")
        manifest.append((fname, len(ch), len(full_text.encode("utf-8")), h))

    idx_lines = [f"# {prefix} MANIFEST (TOTAL_PARTS={total})"]
    for fname, nlines, nbytes, h in manifest:
        idx_lines.append(f"{fname} | body_lines={nlines} | bytes={nbytes} | sha256_8={h}")
    (out_dir / "00_index.txt").write_text("\n".join(idx_lines) + "\n", encoding="utf-8")
    return manifest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    for t in TREES:
        ap.add_argument(f"--{t}", required=True)
    args = ap.parse_args()
    roots = {t: Path(getattr(args, t)) for t in TREES}
    out: List[str] = []

    out.append("# STEP 18: M5 COMPLETE GAPS & BOUNDARIES EXTRACTION (M5-ONLY, ON work/patched)")

    # [0] Hash matrix + non-canonical diffs (y72/c72 vs h72; y73 vs h73)
    out.append("\n## [0] M5 FILE HASH MATRIX (6 TREES)")
    out.append(f"{'FILE':42s} | {'h72':8s} {'y72':8s} {'c72':8s} | {'h73':8s} {'y73':8s} {'c73':8s}")
    non_canon_pairs = []
    for rel in M5_FILES:
        hs = {t: file_sha8(roots[t], rel) for t in TREES}
        out.append(
            f"{rel:42s} | {hs['h72']:8s} {hs['y72']:8s} {hs['c72']:8s} | "
            f"{hs['h73']:8s} {hs['y73']:8s} {hs['c73']:8s}"
        )
        for pair in [("h72", "y72"), ("h72", "c72"), ("h73", "y73")]:
            if hs[pair[0]] != hs[pair[1]]:
                non_canon_pairs.append((rel, pair[0], pair[1]))

    if non_canon_pairs:
        out.append("\n### [0.1] NON-CANONICAL TREE DIFFS (y72/c72 vs h72, y73 vs h73)")
        for rel, ta, tb in non_canon_pairs:
            emit_udiff(out, "non-canonical", rel, roots, ta, tb, context=5)

    # [1] Cross-tree caller & symbol grep
    out.append("\n## [1] CROSS-TREE SYMBOL & CALLER GREP (h72 / h73 / c73)")
    g_h72 = grep_tree(roots["h72"], GREP_SYMBOLS)
    g_h73 = grep_tree(roots["h73"], GREP_SYMBOLS)
    g_c73 = grep_tree(roots["c73"], GREP_SYMBOLS)
    for sym in GREP_SYMBOLS:
        out.append(f"\n### GREP: {sym}")
        for label, g in [("h72", g_h72), ("h73", g_h73), ("c73", g_c73)]:
            hits = g[sym]
            if label == "h73" and hits == g_h72[sym]:
                out.append(f"[{label}] IDENTICAL_TO_h72 ({len(hits)} hits)")
                continue
            if label == "c73" and hits == g_h73[sym]:
                out.append(f"[{label}] IDENTICAL_TO_h73 ({len(hits)} hits)")
                continue
            out.append(f"[{label}] ({len(hits)} hits)")
            for h in hits[:45]:
                out.append(f"  {h}")
            if len(hits) > 45:
                out.append(f"  ... ({len(hits) - 45} more hits truncated)")

    # [2] M5-1: cmm_wpa.c (P1 WPACheckAKM + callers, P4 WPABuildPairMsg1, 4-way clear)
    out.append("\n## [2] M5-1: embedded/security/cmm_wpa.c")
    emit_udiff(out, "M5-1 cmm_wpa.c", "embedded/security/cmm_wpa.c", roots, "h73", "c73", context=5)

    emit_dedup_windows(
        out, "2.1 cmm_wpa.c header L1-L55", "embedded/security/cmm_wpa.c", roots,
        lambda lines, t: [(1, 55)],
    )
    emit_dedup_windows(
        out, "2.2 cmm_wpa.c WPACheckAKM (P1)", "embedded/security/cmm_wpa.c", roots,
        lambda lines, t: find_c_function(lines, "WPACheckAKM", max_lines=180),
    )

    def find_wpacheckakm_callers(lines, t):
        spans = []
        for i, line in enumerate(lines):
            if "WPACheckAKM" in line and not line.strip().startswith(("//", "*", "/*")):
                if re.search(r"BOOLEAN\s+WPACheckAKM", line):
                    continue
                if i > 0 and "BOOLEAN" in lines[i - 1] and "(" in line and "{" in "".join(lines[i : i + 5]):
                    continue
                spans.append((max(1, i + 1 - 45), min(len(lines), i + 1 + 65)))
        return merge_spans(spans, 15)

    emit_dedup_windows(
        out, "2.3 cmm_wpa.c WPACheckAKM callers & AKMMap assignment (P1)",
        "embedded/security/cmm_wpa.c", roots, find_wpacheckakm_callers,
    )
    emit_dedup_windows(
        out, "2.4 cmm_wpa.c WPABuildPairMsg1 (P4)", "embedded/security/cmm_wpa.c", roots,
        lambda lines, t: find_c_function(lines, "WPABuildPairMsg1", max_lines=220),
    )
    emit_dedup_windows(
        out, "2.5 cmm_wpa.c 4-way handshake completion (sae_authenticated clear)",
        "embedded/security/cmm_wpa.c", roots,
        lambda lines, t: find_regex_windows(
            lines,
            r"sae_authenticated\s*=\s*FALSE|WpaState\s*=\s*AS_PTKINITDONE",
            before=20, after=25, merge_gap=15, max_hits=6,
        ),
    )

    # [3] M5-2: owe.c + owe_cmm.h + mlme.h + sta_mgmt_assoc.c + sta/sanity.c + ecc.c
    out.append("\n## [3] M5-2: OWE & ECC (P3/P4/P6 + c73 3 bugs + ECC crash)")
    for rel in [
        "embedded/security/owe.c",
        "embedded/include/security/owe_cmm.h",
        "embedded/include/mlme.h",
        "embedded/fsm/sta_mgmt_assoc.c",
        "embedded/sta/sanity.c",
    ]:
        emit_udiff(out, "M5-2", rel, roots, "h73", "c73", context=5)
    for rel in [
        "embedded/security/owe.c",
        "embedded/include/security/owe_cmm.h",
        "embedded/fsm/sta_mgmt_assoc.c",
        "embedded/sta/sanity.c",
    ]:
        emit_udiff(out, "M5-2 7672->7673", rel, roots, "h72", "h73", context=5)

    emit_dedup_windows(
        out, "3.1 owe.c owe_process_peer_pubkey (P6 infinite loop)",
        "embedded/security/owe.c", roots,
        lambda lines, t: find_c_function(lines, "owe_process_peer_pubkey", max_lines=160)
        or [(1, 145)],
    )
    emit_dedup_windows(
        out, "3.2 owe.c process_ecdh_element (full, incl. tail & LabelErr)",
        "embedded/security/owe.c", roots,
        lambda lines, t: find_c_function(lines, "process_ecdh_element", max_lines=220),
    )
    emit_dedup_windows(
        out, "3.3 owe.c build_owe_dh_ie (full)",
        "embedded/security/owe.c", roots,
        lambda lines, t: find_c_function(lines, "build_owe_dh_ie", max_lines=160),
    )
    emit_dedup_windows(
        out, "3.4 owe.c owe_pmkid_ecdh_process (full)",
        "embedded/security/owe.c", roots,
        lambda lines, t: find_c_function(lines, "owe_pmkid_ecdh_process", max_lines=140),
    )
    emit_dedup_windows(
        out, "3.5 owe_cmm.h owe_pmkid_ecdh_process & OWE_INFO",
        "embedded/include/security/owe_cmm.h", roots,
        lambda lines, t: find_regex_windows(
            lines, r"owe_pmkid_ecdh_process|typedef struct _OWE_INFO",
            before=10, after=30, merge_gap=15,
        ),
    )
    emit_dedup_windows(
        out, "3.6 mlme.h IE_LISTS around ecdh_ie / owe_rsp",
        "embedded/include/mlme.h", roots,
        lambda lines, t: find_regex_windows(
            lines, r"ecdh_ie|owe_rsp", before=15, after=20, merge_gap=15,
        ),
    )
    emit_dedup_windows(
        out, "3.7 sta_mgmt_assoc.c owe_pmkid_ecdh_process caller",
        "embedded/fsm/sta_mgmt_assoc.c", roots,
        lambda lines, t: find_regex_windows(
            lines, r"owe_pmkid_ecdh_process", before=20, after=25, merge_gap=15,
        ),
    )
    emit_dedup_windows(
        out, "3.8 sta/sanity.c IE_EXTENSION_ID_ECDH",
        "embedded/sta/sanity.c", roots,
        lambda lines, t: find_regex_windows(
            lines, r"IE_EXTENSION_ID_ECDH", before=20, after=30, merge_gap=15,
        ),
    )
    emit_dedup_windows(
        out, "3.9 ecc.c ecc_point_find_by_x (full)",
        "embedded/security/ecc.c", roots,
        lambda lines, t: find_c_function(lines, "ecc_point_find_by_x", max_lines=120),
    )

    def find_ecc_caller_func(lines, t):
        spans = []
        for i, line in enumerate(lines):
            if "ecc_point_find_by_x(" in line and "{" not in line:
                spans.append(find_enclosing_c_function(lines, i, max_lines=180))
        return merge_spans(spans, 10)

    emit_dedup_windows(
        out, "3.10 ecc.c ecc_point_find_by_x caller (full enclosing function)",
        "embedded/security/ecc.c", roots, find_ecc_caller_func,
    )

    # [4] M5-3: sae.c + mgmt_entrytb.c + ap_sec.c + oid.h + sec_cmm.h + ap_sec.h + wpa_cmm.h
    out.append("\n## [4] M5-3: SAE & PMKSA ISOLATION (P7 + c73 regression + is_sae)")
    for rel in [
        "embedded/security/sae.c",
        "embedded/mgmt/mgmt_entrytb.c",
        "embedded/ap/ap_sec.c",
        "embedded/include/oid.h",
        "embedded/include/security/sec_cmm.h",
        "embedded/include/security/wpa_cmm.h",
        "embedded/include/ap_sec.h",
    ]:
        emit_udiff(out, "M5-3", rel, roots, "h73", "c73", context=5)

    emit_dedup_windows(
        out, "4.1 sae.c delete_saeinstance_entry (P7 + c73 regression)",
        "embedded/security/sae.c", roots,
        lambda lines, t: find_c_function(lines, "delete_saeinstance_entry", max_lines=100),
    )
    emit_dedup_windows(
        out, "4.2 sae.c set_sae_instance_removable",
        "embedded/security/sae.c", roots,
        lambda lines, t: find_c_function(lines, "set_sae_instance_removable", max_lines=80),
    )
    emit_dedup_windows(
        out, "4.3 sae.c search_sae_instance",
        "embedded/security/sae.c", roots,
        lambda lines, t: find_c_function(lines, "search_sae_instance", max_lines=80),
    )
    emit_dedup_windows(
        out, "4.4 mgmt_entrytb.c MacTableDeleteEntry SAE cleanup",
        "embedded/mgmt/mgmt_entrytb.c", roots,
        lambda lines, t: find_regex_windows(
            lines, r"delete_saeinstance_entry|SaeCfg|DOT11_SAE_SUPPORT",
            before=25, after=25, merge_gap=15, max_hits=6,
        ),
    )
    emit_dedup_windows(
        out, "4.5 ap_sec.c RTMPAddPMKIDCache (full)",
        "embedded/ap/ap_sec.c", roots,
        lambda lines, t: find_c_function(lines, "RTMPAddPMKIDCache", max_lines=140),
    )
    emit_dedup_windows(
        out, "4.6 ap_sec.c is_rsne_pmkid_cache_match (full)",
        "embedded/ap/ap_sec.c", roots,
        lambda lines, t: find_c_function(lines, "is_rsne_pmkid_cache_match", max_lines=100),
    )
    emit_dedup_windows(
        out, "4.7 ap_sec.c store_pmkid_cache_in_sec_config & is_pmkid_cache_in_sec_config",
        "embedded/ap/ap_sec.c", roots,
        lambda lines, t: merge_spans(
            find_c_function(lines, "store_pmkid_cache_in_sec_config", max_lines=80)
            + find_c_function(lines, "is_pmkid_cache_in_sec_config", max_lines=60),
            10,
        ),
    )
    emit_dedup_windows(
        out, "4.8 oid.h AP_BSSID_INFO struct",
        "embedded/include/oid.h", roots,
        lambda lines, t: find_struct_block(lines, r"struct\s+_AP_BSSID_INFO"),
    )
    emit_dedup_windows(
        out, "4.9 sec_cmm.h SECURITY_CONFIG (pmk_cache/sae_authenticated) & PMKID prototypes",
        "embedded/include/security/sec_cmm.h", roots,
        lambda lines, t: find_regex_windows(
            lines,
            r"pmk_cache|sae_authenticated|RTMPAddPMKIDCache|is_rsne_pmkid_cache_match|store_pmkid_cache_in_sec_config",
            before=12, after=18, merge_gap=15, max_hits=10,
        ),
    )

    # [5] M5-4: cmm_sec.c (parse_rsnxe_ie) + cmm_info_element.c (parse_ht_info_ie)
    out.append("\n## [5] M5-4: cmm_sec.c & cmm_info_element.c")
    emit_dedup_windows(
        out, "5.1 cmm_sec.c parse_rsnxe_ie (full, all 6 trees)",
        "embedded/security/cmm_sec.c", roots,
        lambda lines, t: find_c_function(lines, "parse_rsnxe_ie", max_lines=100),
    )
    emit_dedup_windows(
        out, "5.2 cmm_info_element.c parse_ht_info_ie (full, all 6 trees)",
        "embedded/common/cmm_info_element.c", roots,
        lambda lines, t: find_c_function(lines, "parse_ht_info_ie", max_lines=60),
    )

    # [6] M5-5: ap_mgmt_assoc.c (full diffs + missing anchors)
    out.append("\n## [6] M5-5: embedded/fsm/ap_mgmt_assoc.c")
    emit_udiff(out, "M5-5 assoc", "embedded/fsm/ap_mgmt_assoc.c", roots, "h73", "c73", context=5)
    emit_udiff(out, "M5-5 assoc 7672->7673", "embedded/fsm/ap_mgmt_assoc.c", roots, "h72", "h73", context=5)

    emit_dedup_windows(
        out, "6.1 ap_mgmt_assoc.c header L1-L55",
        "embedded/fsm/ap_mgmt_assoc.c", roots,
        lambda lines, t: [(1, 55)],
    )
    emit_dedup_windows(
        out, "6.2 ap_mgmt_assoc.c PeerAssocReqCmmSanity (RSN/RSNXE/REG_CLASS/ECDH/ADD_HT/Vendor/remain_ie_len)",
        "embedded/fsm/ap_mgmt_assoc.c", roots,
        lambda lines, t: find_regex_windows(
            lines,
            r"case IE_RSN:|case IE_RSNXE:|case IE_SUPP_REG_CLASS:|IE_EXTENSION_ID_ECDH|case IE_ADD_HT:|apple_oui|remain_ie_len",
            before=10, after=24, merge_gap=18, max_hits=16,
        ),
    )
    emit_dedup_windows(
        out, "6.3 ap_mgmt_assoc.c ap_cmm_peer_assoc_req_action entry -> Cross-BSS (P8 tr_entry check)",
        "embedded/fsm/ap_mgmt_assoc.c", roots,
        lambda lines, t: find_regex_windows(
            lines,
            r"ap_cmm_peer_assoc_req_action\(|MAC_ADDR_EQUAL\(pEntry->Addr, ie_list->Addr2\)|if \(!RTMPEqualMemory\(ie_list->Addr1",
            before=12, after=55, merge_gap=20, max_hits=6,
        ),
    )
    emit_dedup_windows(
        out, "6.4 ap_mgmt_assoc.c PMK copy skip (P2/P3/P5) + bWscCapable + IAPP + OWE caller + Disassoc",
        "embedded/fsm/ap_mgmt_assoc.c", roots,
        lambda lines, t: find_regex_windows(
            lines,
            r"owe_pmkid_ecdh_process|SEC_ASIC_REMOVE_PAIRWISE_KEY|bWscCapable\s*=\s*FALSE|IAPP_L2_Update_Frame_Send|IS_AKM_SAE_SHA256_Entry\(pEntry\)|IS_AKM_OWE_Entry\(pEntry\)|ap_peer_disassoc_action\(",
            before=14, after=24, merge_gap=18, max_hits=18,
        ),
    )

    # [7] M5-6: ap_mgmt_auth.c (full diffs + deauth/auth_req windows; EXCLUDING M6 FT RSNIE)
    out.append("\n## [7] M5-6: embedded/fsm/ap_mgmt_auth.c (NOTE: M6 FT RSNIE at L134-147 is EXCLUDED from M5)")
    emit_udiff(out, "M5-6 auth", "embedded/fsm/ap_mgmt_auth.c", roots, "h73", "c73", context=5)
    emit_udiff(out, "M5-6 auth 7672->7673", "embedded/fsm/ap_mgmt_auth.c", roots, "h72", "h73", context=5)

    emit_dedup_windows(
        out, "7.1 ap_mgmt_auth.c ap_peer_deauth_action (full)",
        "embedded/fsm/ap_mgmt_auth.c", roots,
        lambda lines, t: find_c_function(lines, "ap_peer_deauth_action", max_lines=170),
    )
    emit_dedup_windows(
        out, "7.2 ap_mgmt_auth.c SAE PMK / sae_authenticated / RTMPAddPMKIDCache windows",
        "embedded/fsm/ap_mgmt_auth.c", roots,
        lambda lines, t: find_regex_windows(
            lines,
            r"sae_authenticated|RTMPAddPMKIDCache|set_sae_instance_removable",
            before=15, after=25, merge_gap=18, max_hits=10,
        ),
    )

    manifest = write_chunked(Path(args.out_dir), "18_m5_complete_gaps", out, max_bytes=26000)
    print(f"Generated {len(manifest)} parts in {args.out_dir}")
    for fn, nl, nb, h in manifest:
        print(f"  {fn}: {nl} lines, {nb} bytes, sha8={h}")


if __name__ == "__main__":
    main()
