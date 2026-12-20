#!/usr/bin/env python3
import difflib
import hashlib
import pathlib
import re

TREE_SPECS = [
    ("h72", "hanwckf_7672"),
    ("y72", "yuzhii0718_7672"),
    ("c72", "chasey_7672"),
    ("h73", "hanwckf_7673"),
    ("y73", "yuzhii0718_7673"),
    ("c73", "chasey_7673"),
]
TREES = [alias for alias, _ in TREE_SPECS]
MARKER = "embedded/security/cmm_wpa.c"
OUT_DIR = pathlib.Path("out_13")
MAX_BYTES = 44000


def find_tree_roots():
    roots = {}
    cwd = pathlib.Path(".").resolve()
    for alias, dirname in TREE_SPECS:
        direct = cwd / "work" / "patched" / dirname / "mt_wifi"
        if (direct / MARKER).is_file():
            roots[alias] = direct
    if len(roots) == len(TREE_SPECS):
        return roots

    candidates = []
    for p in cwd.rglob("cmm_wpa.c"):
        s = p.as_posix()
        if s.endswith("/" + MARKER):
            candidates.append(pathlib.Path(s[: -len(MARKER) - 1]))

    for alias, dirname in TREE_SPECS:
        if alias in roots:
            continue
        matched = [b for b in candidates if dirname in b.parts or alias in b.parts]
        if not matched:
            raise SystemExit(
                f"ERROR: Cannot locate tree '{alias}' (dir '{dirname}') containing {MARKER}. "
                f"Found: {candidates}"
            )
        matched.sort(key=lambda x: len(x.parts))
        roots[alias] = matched[0]
    return roots


def read_lines(path):
    return path.read_text(encoding="utf-8", errors="replace").splitlines(True)


def file_sha8(path):
    if not path.is_file():
        return "MISSING"
    return hashlib.sha256(path.read_bytes()).hexdigest()[:8]


def text_sha8(text):
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:8]


def format_sha_matrix(roots, relpaths):
    out = []
    for rel in relpaths:
        out.append(f"FILE: {rel}\n")
        for alias in TREES:
            p = roots[alias] / rel
            if p.is_file():
                lines = read_lines(p)
                out.append(f"  {alias}: sha8={file_sha8(p)} lines={len(lines)}\n")
            else:
                out.append(f"  {alias}: MISSING\n")
    return "".join(out)


def make_udiff(roots, rel, src, dst, max_lines=None, filter_regex=None):
    p1 = roots[src] / rel
    p2 = roots[dst] / rel
    header = f"### UDIFF: {rel} ({src} -> {dst})\n"
    if not p1.is_file() or not p2.is_file():
        return header + f"[MISSING] {src}={p1.is_file()} {dst}={p2.is_file()}\n\n"
    l1 = read_lines(p1)
    l2 = read_lines(p2)
    if l1 == l2:
        return header + "[IDENTICAL]\n\n"

    diff_lines = list(
        difflib.unified_diff(l1, l2, fromfile=f"{src}/{rel}", tofile=f"{dst}/{rel}", n=3)
    )
    if filter_regex and max_lines and len(diff_lines) > max_lines:
        pat = re.compile(filter_regex)
        kept = diff_lines[:2]
        hunk = []
        hunk_total = 0
        hunk_kept = 0
        for line in diff_lines[2:]:
            if line.startswith("@@ "):
                if hunk:
                    hunk_total += 1
                    if pat.search("".join(hunk)):
                        kept.extend(hunk)
                        hunk_kept += 1
                hunk = [line]
            else:
                hunk.append(line)
        if hunk:
            hunk_total += 1
            if pat.search("".join(hunk)):
                kept.extend(hunk)
                hunk_kept += 1
        note = (
            f"[FILTERED HUNKS: kept {hunk_kept}/{hunk_total} hunks matching "
            f"/{filter_regex}/ (full diff was {len(diff_lines)} lines)]\n"
        )
        return header + note + "".join(kept) + "\n"

    if max_lines and len(diff_lines) > max_lines:
        body = "".join(diff_lines[:max_lines])
        body += f"... [TRUNCATED: total {len(diff_lines)} diff lines, showed first {max_lines}] ...\n"
        return header + body + "\n"

    return header + "".join(diff_lines) + "\n"


def extract_c_func(lines, func_name):
    sig_pat = re.compile(rf"\b{re.escape(func_name)}\s*\(")
    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith(("//", "*", "/*", "#")):
            continue
        if not sig_pat.search(line):
            continue
        open_idx = None
        for j in range(idx, min(idx + 35, len(lines))):
            clean = re.sub(r"/\*.*?\*/", "", lines[j])
            clean = re.sub(r"//.*", "", clean)
            if ";" in clean and "{" not in clean:
                break
            if "{" in clean:
                open_idx = j
                break
        if open_idx is None:
            continue
        start_idx = idx
        if start_idx > 0 and re.match(r"^[A-Za-z_][A-Za-z0-9_\s\*]*$", lines[start_idx - 1].strip()):
            prev = lines[start_idx - 1].strip()
            if prev and not prev.endswith((";", "}", "{", ":", "*/")):
                start_idx -= 1
        end_idx = None
        for k in range(open_idx + 1, len(lines)):
            if re.match(r"^\}\s*(?:/\*.*\*/\s*)?$", lines[k]):
                end_idx = k
                break
        if end_idx is not None:
            return start_idx, end_idx
    return None


def dump_func_6trees(roots, rel, func_name):
    out = [f"### FUNC: {rel} :: {func_name}\n"]
    seen = {}
    for alias in TREES:
        p = roots[alias] / rel
        if not p.is_file():
            out.append(f"[MISSING] {alias}:{rel}\n")
            continue
        lines = read_lines(p)
        span = extract_c_func(lines, func_name)
        if not span:
            out.append(f"[NOT FOUND] {alias}:{rel} :: {func_name}\n")
            continue
        s, e = span
        body = "".join(lines[s : e + 1])
        sha = text_sha8(body)
        if sha in seen:
            ref_alias, ref_s, ref_e = seen[sha]
            offset = s - ref_s
            out.append(
                f"[IDENTICAL] {alias}:{rel} L{s+1}-L{e+1} sha8={sha} "
                f"(== {ref_alias} L{ref_s+1}-L{ref_e+1}, offset={offset:+d})\n"
            )
        else:
            seen[sha] = (alias, s, e)
            out.append(f"[UNIQUE] {alias}:{rel} L{s+1}-L{e+1} sha8={sha}\n")
            for ln in range(s, e + 1):
                out.append(f"{ln+1:5d}: {lines[ln]}")
    out.append("\n")
    return "".join(out)


def extract_macro_block(lines, macro_name):
    pat = re.compile(rf"^\s*#\s*define\s+{re.escape(macro_name)}\b")
    for idx, line in enumerate(lines):
        if pat.match(line):
            end = idx
            while end < len(lines) and lines[end].rstrip("\r\n").endswith("\\"):
                end += 1
            return idx, min(end, len(lines) - 1)
    return None


def dump_macro_6trees(roots, rel, macro_name):
    out = [f"### MACRO: {rel} :: {macro_name}\n"]
    seen = {}
    for alias in TREES:
        p = roots[alias] / rel
        if not p.is_file():
            out.append(f"[MISSING] {alias}:{rel}\n")
            continue
        lines = read_lines(p)
        span = extract_macro_block(lines, macro_name)
        if not span:
            out.append(f"[NOT FOUND] {alias}:{rel} :: {macro_name}\n")
            continue
        s, e = span
        body = "".join(lines[s : e + 1])
        sha = text_sha8(body)
        if sha in seen:
            ref_alias, ref_s, ref_e = seen[sha]
            out.append(
                f"[IDENTICAL] {alias}:{rel} L{s+1}-L{e+1} sha8={sha} "
                f"(== {ref_alias} L{ref_s+1}-L{ref_e+1}, offset={s-ref_s:+d})\n"
            )
        else:
            seen[sha] = (alias, s, e)
            out.append(f"[UNIQUE] {alias}:{rel} L{s+1}-L{e+1} sha8={sha}\n")
            for ln in range(s, e + 1):
                out.append(f"{ln+1:5d}: {lines[ln]}")
    out.append("\n")
    return "".join(out)


def grep_tree(roots, alias, subdir, pattern, ctx=6, max_hits=60):
    base = roots[alias] / subdir
    pat = re.compile(pattern)
    out = [f"### GREP: {alias}:{subdir} | /{pattern}/ (ctx={ctx})\n"]
    hits = 0
    if not base.exists():
        return "".join(out) + "[SUBDIR MISSING]\n\n"

    files = sorted(p for p in base.rglob("*") if p.is_file() and p.suffix in (".c", ".h"))
    for p in files:
        rel = p.relative_to(roots[alias]).as_posix()
        lines = read_lines(p)
        matched_idxs = [i for i, l in enumerate(lines) if pat.search(l)]
        if not matched_idxs:
            continue
        ranges = []
        for idx in matched_idxs:
            s = max(0, idx - ctx)
            e = min(len(lines) - 1, idx + ctx)
            if ranges and s <= ranges[-1][1] + 1:
                ranges[-1] = (ranges[-1][0], max(ranges[-1][1], e))
            else:
                ranges.append((s, e))
        for s, e in ranges:
            hits += 1
            if hits > max_hits:
                out.append(f"... [TRUNCATED after {max_hits} merged hit blocks] ...\n\n")
                return "".join(out)
            out.append(f"[HIT #{hits}] {alias}:{rel} L{s+1}-L{e+1}\n")
            for ln in range(s, e + 1):
                out.append(f"{ln+1:5d}: {lines[ln]}")
    if hits == 0:
        out.append("[NO HITS]\n")
    out.append("\n")
    return "".join(out)


def list_changed_files(roots, src, dst, subdir="embedded"):
    b1 = roots[src] / subdir
    b2 = roots[dst] / subdir
    rels = set()
    for b in (b1, b2):
        if b.exists():
            for p in b.rglob("*"):
                if p.is_file() and p.suffix in (".c", ".h"):
                    rels.add(p.relative_to(b.parent).as_posix())
    changed = []
    for rel in sorted(rels):
        p1 = roots[src] / rel
        p2 = roots[dst] / rel
        s1 = file_sha8(p1)
        s2 = file_sha8(p2)
        if s1 != s2:
            l1 = len(read_lines(p1)) if p1.is_file() else -1
            l2 = len(read_lines(p2)) if p2.is_file() else -1
            changed.append((rel, s1, l1, s2, l2))
    return changed


def split_into_chunks(sections, max_bytes=MAX_BYTES):
    chunks = []
    cur = []
    cur_bytes = 0

    def flush():
        nonlocal cur, cur_bytes
        if cur:
            chunks.append("".join(cur))
            cur = []
            cur_bytes = 0

    for sec in sections:
        sec_bytes = len(sec.encode("utf-8"))
        if sec_bytes <= max_bytes:
            if cur_bytes + sec_bytes > max_bytes:
                flush()
            cur.append(sec)
            cur_bytes += sec_bytes
        else:
            for line in sec.splitlines(True):
                lb = len(line.encode("utf-8"))
                if cur_bytes + lb > max_bytes and cur:
                    flush()
                cur.append(line)
                cur_bytes += lb
    flush()
    return chunks


def main():
    roots = find_tree_roots()
    sections = []

    # [B0] Complete inventory of all h73 != c73 files in embedded/
    changed_h73_c73 = list_changed_files(roots, "h73", "c73", "embedded")
    b0 = ["=== [B0] ALL CHANGED FILES IN embedded/ (h73 -> c73) ===\n"]
    b0.append(f"TOTAL CHANGED FILES: {len(changed_h73_c73)}\n")
    for rel, s1, l1, s2, l2 in changed_h73_c73:
        h72_s = file_sha8(roots["h72"] / rel)
        y72_s = file_sha8(roots["y72"] / rel)
        c72_s = file_sha8(roots["c72"] / rel)
        y73_s = file_sha8(roots["y73"] / rel)
        flags = []
        if not (h72_s == y72_s == c72_s):
            flags.append(f"7672_DIFF(h72={h72_s},y72={y72_s},c72={c72_s})")
        if s1 != y73_s:
            flags.append(f"y73_DIFF({y73_s})")
        if h72_s != s1:
            flags.append(f"h72!=h73({h72_s})")
        flag_str = " | " + ", ".join(flags) if flags else ""
        b0.append(f"  {rel}: h73={s1}({l1}L) -> c73={s2}({l2}L){flag_str}\n")
    b0.append("\n")
    sections.append("".join(b0))

    # [B1] M4 REMAINING BOUNDARIES
    sections.append("=== [B1] M4 REMAINING BOUNDARIES ===\n\n")
    sections.append(
        grep_tree(
            roots,
            "c73",
            "embedded/include",
            r"\bRESET_FRAGFRAME\b|\bFRAGMENT_FRAME\b|\bFragFrame\b",
            ctx=8,
            max_hits=30,
        )
    )
    sections.append(
        grep_tree(
            roots,
            "h72",
            "embedded/include",
            r"\bRESET_FRAGFRAME\b",
            ctx=8,
            max_hits=10,
        )
    )
    sections.append(dump_macro_6trees(roots, "embedded/include/rtmp.h", "CONVERT_TO_802_3"))
    sections.append(make_udiff(roots, "embedded/common/cmm_data.c", "h73", "c73"))
    sections.append(make_udiff(roots, "embedded/common/cmm_data.c", "h72", "h73", max_lines=350))
    sections.append(make_udiff(roots, "embedded/ap/ap_data.c", "h72", "h73", max_lines=350))

    # [B2] M5 REMAINING BOUNDARIES
    sections.append("=== [B2] M5 REMAINING BOUNDARIES ===\n\n")
    sections.append(make_udiff(roots, "embedded/fsm/ap_mgmt_auth.c", "h73", "c73"))
    sections.append(make_udiff(roots, "embedded/fsm/ap_mgmt_auth.c", "h72", "h73", max_lines=350))
    sections.append(make_udiff(roots, "embedded/security/sae.c", "h73", "c73"))
    sections.append(make_udiff(roots, "embedded/security/sae.c", "h72", "h73", max_lines=350))
    sections.append(make_udiff(roots, "embedded/fsm/ap_mgmt_assoc.c", "h72", "h73", max_lines=350))
    sections.append(make_udiff(roots, "embedded/mgmt/mgmt_entrytb.c", "h72", "h73", max_lines=350))

    # Auto-discover all other h73 -> c73 changed files tied to M5 (OWE / PMKID / SAE / IE_LISTS / AP_BSSID_INFO)
    already_dumped = {
        "embedded/ap/ap_data.c",
        "embedded/sta/sta_data.c",
        "embedded/common/cmm_data.c",
        "embedded/fsm/ap_mgmt_assoc.c",
        "embedded/fsm/ap_mgmt_auth.c",
        "embedded/security/sae.c",
        "embedded/mgmt/mgmt_entrytb.c",
        "embedded/include/security/sec_cmm.h",
        "embedded/common/ft.c",
        "embedded/security/cmm_wpa.c",
    }
    m5_sym_regex = (
        r"\b(owe_pmkid_ecdh_process|owe_rsp|build_owe_dh_ie|ecdh_ie|is_sae|"
        r"store_pmkid_cache_in_sec_config|is_pmkid_cache_in_sec_config|"
        r"set_sae_instance_removable|sae_authenticated|sae_pmkid|"
        r"AP_BSSID_INFO|RTMPValidatePMKIDCache|PMKIDCache|PMKCachePeriod)\b"
    )
    m5_sym_pat = re.compile(m5_sym_regex)
    m5_extra_files = []
    for rel, *_ in changed_h73_c73:
        if rel in already_dumped:
            continue
        diff_txt = make_udiff(roots, rel, "h73", "c73")
        if m5_sym_pat.search(diff_txt) or "owe" in rel.lower() or "pmk" in rel.lower():
            m5_extra_files.append((rel, diff_txt))

    sections.append(
        f"### AUTO-DISCOVERED M5 CROSS-FILE DIFFS (count={len(m5_extra_files)})\n"
        + "".join(f"  - {rel}\n" for rel, _ in m5_extra_files)
        + "\n"
    )
    if m5_extra_files:
        sections.append(format_sha_matrix(roots, [r for r, _ in m5_extra_files]) + "\n")
    for rel, diff_txt in m5_extra_files:
        sections.append(diff_txt)
        sections.append(
            make_udiff(roots, rel, "h72", "h73", max_lines=220, filter_regex=m5_sym_regex)
        )

    sections.append(
        grep_tree(
            roots,
            "c73",
            "embedded",
            r"\b(store_pmkid_cache_in_sec_config|is_pmkid_cache_in_sec_config|is_sae)\b",
            ctx=5,
            max_hits=40,
        )
    )
    sections.append(
        grep_tree(
            roots,
            "h72",
            "embedded/include",
            r"\brsnxe_content\b|\bMAX_LEN_OF_RSNXEIE\b",
            ctx=4,
            max_hits=20,
        )
    )
    sections.append(
        grep_tree(
            roots,
            "c73",
            "embedded",
            r"crypto/utils\.h|\bcrypto_memneq\b|\bmemzero_explicit\b",
            ctx=2,
            max_hits=30,
        )
    )

    # [B3] M6 REMAINING BOUNDARIES
    sections.append("=== [B3] M6 REMAINING BOUNDARIES ===\n\n")
    sections.append(dump_func_6trees(roots, "embedded/common/ft.c", "FT_AuthReqRsnValidation"))
    sections.append(make_udiff(roots, "embedded/common/ft.c", "h72", "h73", max_lines=350))
    sections.append(
        grep_tree(
            roots,
            "h72",
            "embedded/include",
            r"\b_FT_OPTION_FIELD\b|\bFT_OPTION_FIELD\b|\b_FT_FTIE\b|\bMAX_LEN_GTK\b|\bFT_R1KH_ID_LEN\b|\bFT_ROKH_ID_LEN\b",
            ctx=6,
            max_hits=30,
        )
    )
    sections.append(
        grep_tree(
            roots,
            "h73",
            "embedded/include",
            r"\b_FT_OPTION_FIELD\b|\bFT_OPTION_FIELD\b",
            ctx=6,
            max_hits=10,
        )
    )
    sections.append(
        grep_tree(
            roots,
            "h73",
            "embedded",
            r"\bFT_FTIeParse\s*\(",
            ctx=10,
            max_hits=15,
        )
    )

    # Write chunked output to out_13/
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for old in OUT_DIR.glob("13_m4_m6_boundaries_p*.txt"):
        old.unlink()

    chunks = split_into_chunks(sections, max_bytes=MAX_BYTES)
    total = len(chunks)
    guide = [f"=== 13_m4_m6_boundaries UPLOAD GUIDE (TOTAL PARTS: {total}) ===\n"]
    for idx, body in enumerate(chunks, 1):
        fn = f"13_m4_m6_boundaries_p{idx}of{total}.txt"
        body_bytes = body.encode("utf-8")
        body_sha8 = hashlib.sha256(body_bytes).hexdigest()[:8]
        body_lines = body.count("\n")
        header = (
            f"=== FILE: {fn} | PART {idx}/{total} | "
            f"BODY_LINES: {body_lines} | BODY_BYTES: {len(body_bytes)} ===\n\n"
        )
        footer = f"\n=== EOF: {fn} | SHA256_8: {body_sha8} ===\n"
        full_text = header + body + footer
        (OUT_DIR / fn).write_text(full_text, encoding="utf-8")
        guide.append(
            f"  [{idx}/{total}] {fn} | lines={body_lines} | "
            f"bytes={len(full_text.encode('utf-8'))} | sha8={body_sha8}\n"
        )

    guide_text = "".join(guide)
    (OUT_DIR / "00_UPLOAD_GUIDE_13.txt").write_text(guide_text, encoding="utf-8")
    print(guide_text)


if __name__ == "__main__":
    main()
