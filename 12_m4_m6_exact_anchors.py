#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, re, glob, hashlib, difflib, pathlib

BASE = pathlib.Path("/home/runner/work/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/work/patched")
TREES = {
    "h72": BASE / "hanwckf_7672/mt_wifi",
    "y72": BASE / "yuzhii0718_7672/mt_wifi",
    "c72": BASE / "chasey_7672/mt_wifi",
    "h73": BASE / "hanwckf_7673/mt_wifi",
    "y73": BASE / "yuzhii0718_7673/mt_wifi",
    "c73": BASE / "chasey_7673/mt_wifi",
}

OUT_PREFIX = "12_m4_m6_exact_anchors"
MAX_PART_BYTES = 45000

out_lines = []

def emit(s=""):
    out_lines.append(s)

def sha8_file(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()[:8]

def read_lines(p):
    return p.read_text(encoding="utf-8", errors="replace").splitlines()

def extract_c_func(path, func_name, max_lines=600):
    lines = read_lines(path)
    # Match function definition (not prototype ending in ';')
    pat = re.compile(rf'\b{re.escape(func_name)}\s*\(')
    for i, ln in enumerate(lines):
        if not pat.search(ln):
            continue
        if ln.lstrip().startswith(("//", "*", "/*")):
            continue
        # Look ahead up to 15 lines for '{' before ';'
        joined = ""
        brace_line = None
        for j in range(i, min(len(lines), i + 18)):
            s = re.sub(r'//.*', '', lines[j])
            if '{' in s:
                brace_line = j
                break
            if ';' in s:
                break
        if brace_line is None:
            continue
        # Walk backwards up to 3 lines for return type
        start = i
        while start > 0 and lines[start - 1].strip() and not lines[start - 1].strip().endswith((";", "}", "*/")):
            if lines[start - 1].lstrip().startswith("#"):
                break
            start -= 1
            if i - start >= 3:
                break
        depth = 0
        end = brace_line
        in_block_comment = False
        for k in range(brace_line, min(len(lines), brace_line + max_lines)):
            s = lines[k]
            idx = 0
            while idx < len(s):
                if in_block_comment:
                    end_c = s.find("*/", idx)
                    if end_c == -1:
                        break
                    in_block_comment = False
                    idx = end_c + 2
                    continue
                if s[idx:idx+2] == "/*":
                    in_block_comment = True
                    idx += 2
                    continue
                if s[idx:idx+2] == "//":
                    break
                if s[idx] == '{':
                    depth += 1
                elif s[idx] == '}':
                    depth -= 1
                idx += 1
            end = k
            if depth == 0 and k >= brace_line:
                break
        return start + 1, end + 1, lines[start:end + 1]
    return None, None, None

def emit_func_dedup(rel_path, func_name, tree_list=("h72", "y72", "c72", "h73", "y73", "c73")):
    emit(f"\n### FUNC: {rel_path} :: {func_name}")
    seen = {}
    for t in tree_list:
        p = TREES[t] / rel_path
        if not p.exists():
            emit(f"[MISSING_FILE] {t}:{rel_path}")
            continue
        s, e, body = extract_c_func(p, func_name)
        if body is None:
            emit(f"[NO_FUNC] {t}:{rel_path}::{func_name}")
            continue
        raw = "\n".join(body)
        h = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        if h in seen:
            ref_t, ref_s, ref_e = seen[h]
            emit(f"[IDENTICAL] {t}:{rel_path} L{s}-L{e} sha8={h} (== {ref_t} L{ref_s}-L{ref_e}, offset={s-ref_s:+d})")
        else:
            seen[h] = (t, s, e)
            emit(f"[UNIQUE] {t}:{rel_path} L{s}-L{e} sha8={h}")
            for ln_no, ln in enumerate(body, s):
                emit(f"{ln_no:5d}: {ln}")

def emit_udiff(rel_path, t1, t2):
    emit(f"\n### UDIFF: {rel_path} ({t1} -> {t2})")
    p1, p2 = TREES[t1] / rel_path, TREES[t2] / rel_path
    if not p1.exists() or not p2.exists():
        emit("[MISSING_FILE]")
        return
    a = read_lines(p1)
    b = read_lines(p2)
    diff = list(difflib.unified_diff(a, b, fromfile=f"{t1}/{rel_path}", tofile=f"{t2}/{rel_path}", n=3, lineterm=""))
    if not diff:
        emit("[IDENTICAL]")
    else:
        for d in diff:
            emit(d)

def emit_grep_dir(tree, rel_dir, pattern, ctx=5, max_hits=30):
    emit(f"\n### GREP: {tree}:{rel_dir} | /{pattern}/ (ctx={ctx})")
    root = TREES[tree] / rel_dir
    rx = re.compile(pattern)
    hits = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix not in (".c", ".h"):
            continue
        lines = read_lines(p)
        rel = p.relative_to(TREES[tree]).as_posix()
        for i, ln in enumerate(lines):
            if rx.search(ln):
                hits += 1
                if hits <= max_hits:
                    s = max(0, i - ctx)
                    e = min(len(lines), i + ctx + 1)
                    emit(f"[HIT #{hits}] {tree}:{rel} L{s+1}-L{e}")
                    for k in range(s, e):
                        emit(f"{k+1:5d}: {lines[k]}")
    if hits == 0:
        emit("[NO_MATCH]")
    elif hits > max_hits:
        emit(f"[TRUNCATED] total_hits={hits}")

# ==============================================================================
# P0: 6-TREE FULL SHA256 MATRIX FOR ALL M4 / M5 / M6 CORE FILES
# ==============================================================================
emit("=== [P0] 6-TREE SHA256 MATRIX (M4 / M5 / M6 CORE FILES) ===")
CORE_FILES = [
    "embedded/ap/ap_data.c",
    "embedded/sta/sta_data.c",
    "embedded/common/cmm_data.c",
    "embedded/include/rtmp.h",
    "embedded/fsm/ap_mgmt_assoc.c",
    "embedded/fsm/ap_mgmt_auth.c",
    "embedded/mgmt/mgmt_entrytb.c",
    "embedded/security/sae.c",
    "embedded/include/security/sec_cmm.h",
    "embedded/common/ft.c",
    "embedded/sta/sanity.c",
    "embedded/include/ft.h",
]
for rf in CORE_FILES:
    emit(f"FILE: {rf}")
    for t in ("h72", "y72", "c72", "h73", "y73", "c73"):
        p = TREES[t] / rf
        if p.exists():
            emit(f"  {t}: sha8={sha8_file(p)} lines={len(read_lines(p))}")
        else:
            emit(f"  {t}: [MISSING]")

# ==============================================================================
# P1: M4 EXACT ANCHORS (de_fragment_data_pkt, 802_3/802_11 rx, CONVERT_TO_802_3)
# ==============================================================================
emit("\n=== [P1] M4 EXACT ANCHORS ===")
# Auto-locate de_fragment_data_pkt definition
def_file = None
for p in sorted((TREES["h72"] / "embedded").rglob("*.c")):
    txt = p.read_text(encoding="utf-8", errors="replace")
    if re.search(r'\bde_fragment_data_pkt\s*\([^;]*\)\s*\{', txt, re.S):
        def_file = p.relative_to(TREES["h72"]).as_posix()
        break
emit(f"de_fragment_data_pkt located at: {def_file}")
if def_file:
    emit_func_dedup(def_file, "de_fragment_data_pkt")
else:
    emit_grep_dir("h72", "embedded", r'\bde_fragment_data_pkt\s*\(', ctx=4, max_hits=15)

emit_func_dedup("embedded/ap/ap_data.c", "ap_ieee_802_3_data_rx")
emit_func_dedup("embedded/sta/sta_data.c", "sta_ieee_802_3_data_rx")
emit_udiff("embedded/ap/ap_data.c", "h72", "c72")
emit_udiff("embedded/ap/ap_data.c", "h73", "c73")
emit_udiff("embedded/sta/sta_data.c", "h72", "c72")
emit_udiff("embedded/sta/sta_data.c", "h73", "c73")
emit_grep_dir("c73", "embedded", r'\bCONVERT_TO_802_3\s*\(', ctx=8, max_hits=20)

# ==============================================================================
# P2: M5 EXACT ANCHORS (ap_mgmt_assoc.c diffs, SAE cleanup & sae_authenticated, parse_rsnxe_ie)
# ==============================================================================
emit("\n=== [P2] M5 EXACT ANCHORS ===")
emit_udiff("embedded/fsm/ap_mgmt_assoc.c", "h72", "c72")
emit_udiff("embedded/fsm/ap_mgmt_assoc.c", "h73", "c73")
emit_udiff("embedded/mgmt/mgmt_entrytb.c", "h73", "c73")
emit_udiff("embedded/include/security/sec_cmm.h", "h73", "c73")
emit_func_dedup("embedded/security/sae.c", "delete_saeinstance_entry")
emit_grep_dir("c73", "embedded", r'\bsae_authenticated\b|\bsae_pmkid\b', ctx=6, max_hits=30)
# Locate parse_rsnxe_ie
rsnxe_file = None
for p in sorted((TREES["h72"] / "embedded").rglob("*.c")):
    if re.search(r'\bparse_rsnxe_ie\s*\(', p.read_text(encoding="utf-8", errors="replace")):
        s, e, b = extract_c_func(p, "parse_rsnxe_ie")
        if b is not None:
            rsnxe_file = p.relative_to(TREES["h72"]).as_posix()
            break
emit(f"parse_rsnxe_ie located at: {rsnxe_file}")
if rsnxe_file:
    emit_func_dedup(rsnxe_file, "parse_rsnxe_ie")

# ==============================================================================
# P3: M6 EXACT ANCHORS (ALL FT validation/handler functions + FT_FTIeParse + FT_CalculateMIC + macros)
# ==============================================================================
emit("\n=== [P3] M6 EXACT ANCHORS ===")
emit_func_dedup("embedded/common/ft.c", "FT_AuthReqHandler")
emit_func_dedup("embedded/common/ft.c", "FT_AuthConfirmHandler")
emit_func_dedup("embedded/common/ft.c", "FT_AssocReqHandler")
emit_func_dedup("embedded/common/ft.c", "FT_AuthConfirmRsnValidation")
emit_func_dedup("embedded/common/ft.c", "FT_AssocReqRsnValidation")
emit_func_dedup("embedded/common/ft.c", "FT_FTIeParse")
emit_func_dedup("embedded/common/ft.c", "FT_CalculateMIC")
emit_grep_dir("h72", "embedded/include", r'\bMAX_OCI_LEN\b|\bstruct _FT_OPTION_FIELD\b|\bFT_FTIE_INFO\b', ctx=10, max_hits=15)
emit_grep_dir("h73", "embedded/include", r'\bMAX_OCI_LEN\b|\bstruct _FT_OPTION_FIELD\b', ctx=6, max_hits=10)
emit_udiff("embedded/common/ft.c", "h72", "c72")
emit_udiff("embedded/common/ft.c", "h73", "c73")

# ==============================================================================
# P4: OPTIONAL B3.1 HEADER (cmm_wpa_adhoc.c L115-L155)
# ==============================================================================
emit("\n=== [P4] B3.1 cmm_wpa_adhoc.c L115-L155 (h72 == all 6 trees) ===")
adhoc = read_lines(TREES["h72"] / "embedded/security/cmm_wpa_adhoc.c")
for ln_no in range(115, min(len(adhoc), 155) + 1):
    emit(f"{ln_no:5d}: {adhoc[ln_no - 1]}")

# ==============================================================================
# SPLIT INTO <= 45KB PARTS WITH EOF SHA256_8
# ==============================================================================
parts = []
cur = []
cur_bytes = 0
for ln in out_lines:
    b = len((ln + "\n").encode("utf-8"))
    if cur and cur_bytes + b > MAX_PART_BYTES:
        parts.append(cur)
        cur = [ln]
        cur_bytes = b
    else:
        cur.append(ln)
        cur_bytes += b
if cur:
    parts.append(cur)

total = len(parts)
for idx, body_lines in enumerate(parts, 1):
    fn = f"{OUT_PREFIX}_p{idx}of{total}.txt"
    body = "\n".join(body_lines) + "\n"
    sha8 = hashlib.sha256(body.encode("utf-8")).hexdigest()[:8]
    header = f"=== FILE: {fn} | PART {idx}/{total} | BODY_LINES: {len(body_lines)} | BODY_BYTES: {len(body.encode('utf-8'))} ===\n"
    footer = f"=== EOF: {fn} | SHA256_8: {sha8} ===\n"
    pathlib.Path(fn).write_text(header + body + footer, encoding="utf-8")
    print(f"WROTE {fn} | bytes={len((header+body+footer).encode('utf-8'))} | sha8={sha8}")
