#!/usr/bin/env python3
import argparse
import difflib
import os
import re


def parse_args():
    ap = argparse.ArgumentParser(description="Step 19: M5 final micro-anchors extractor")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--h72", required=True)
    ap.add_argument("--y72", required=True)
    ap.add_argument("--c72", required=True)
    ap.add_argument("--h73", required=True)
    ap.add_argument("--y73", required=True)
    ap.add_argument("--c73", required=True)
    ap.add_argument("--max-bytes", type=int, default=28000)
    return ap.parse_args()


def resolve_path(roots, tree, rel):
    base = roots[tree]
    p = os.path.join(base, rel)
    if os.path.exists(p):
        return p
    alt = os.path.join(base, "mt_wifi", rel)
    if os.path.exists(alt):
        return alt
    return p


def read_lines(roots, tree, rel):
    p = resolve_path(roots, tree, rel)
    if not os.path.exists(p):
        return None
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        return f.read().splitlines()


def dump_win(roots, out, title, tree, rel, start, end):
    ls = read_lines(roots, tree, rel)
    out.append(f"### {title} [{tree}:{rel} L{start}-L{end}]")
    if ls is None:
        out.append("MISSING")
        return
    s = max(1, start)
    e = min(len(ls), end)
    for i in range(s, e + 1):
        out.append(f"{i:5d}: {ls[i - 1]}")


def dump_diff(roots, out, title, t1, t2, rel, max_lines=300):
    a = read_lines(roots, t1, rel)
    b = read_lines(roots, t2, rel)
    out.append(f"### UDIFF {t1}->{t2}: {rel} ({title})")
    if a is None or b is None:
        out.append("MISSING")
        return
    d = list(difflib.unified_diff(a, b, fromfile=f"{t1}/{rel}", tofile=f"{t2}/{rel}", lineterm="", n=3))
    out.append(f"[DIFF_LINES={len(d)}]")
    out.extend(d[:max_lines])
    if len(d) > max_lines:
        out.append(f"... TRUNCATED ({len(d) - max_lines} more lines)")


def grep_tree(roots, out, title, tree, pattern, subdirs=("embedded",)):
    out.append(f"### GREP {title} [{tree}] /{pattern}/")
    rx = re.compile(pattern)
    hits = []
    base = roots[tree]
    for sd in subdirs:
        top = os.path.join(base, sd)
        if not os.path.isdir(top):
            alt_top = os.path.join(base, "mt_wifi", sd)
            if os.path.isdir(alt_top):
                top = alt_top
            else:
                continue
        for dp, _, fns in os.walk(top):
            for fn in sorted(fns):
                if not fn.endswith((".c", ".h")):
                    continue
                fp = os.path.join(dp, fn)
                rel = os.path.relpath(fp, base)
                with open(fp, "r", encoding="utf-8", errors="replace") as f:
                    for idx, line in enumerate(f, 1):
                        if rx.search(line):
                            hits.append(f"  {rel}:{idx}: {line.strip()}")
    out.append(f"({len(hits)} hits)")
    out.extend(hits[:80])


def write_paginated(text, out_dir, prefix="19_m5_final_anchors", max_bytes=28000):
    os.makedirs(out_dir, exist_ok=True)
    lines = text.splitlines(keepends=True)
    chunks, cur, cur_bytes = [], [], 0
    for ln in lines:
        ln_bytes = len(ln.encode("utf-8"))
        if cur and cur_bytes + ln_bytes > max_bytes:
            chunks.append("".join(cur))
            cur, cur_bytes = [], 0
        cur.append(ln)
        cur_bytes += ln_bytes
    if cur or not chunks:
        chunks.append("".join(cur))

    total = len(chunks)
    written = []
    for idx, body in enumerate(chunks, 1):
        out_path = os.path.join(out_dir, f"{prefix}_p{idx}of{total}.txt")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(body)
        written.append((out_path, len(body.encode("utf-8"))))
    return written


def main():
    args = parse_args()
    roots = {
        "h72": args.h72,
        "y72": args.y72,
        "c72": args.c72,
        "h73": args.h73,
        "y73": args.y73,
        "c73": args.c73,
    }

    out = ["# STEP 19: M5 FINAL MICRO-ANCHORS"]

    # 1. cmm_wpa.c h72->h73 diff + WPAValidateRSNIE callers + wpa_rsne_sanity + WpaEAPOLKeyAction KeyAck=0
    dump_diff(roots, out, "cmm_wpa 7672->7673", "h72", "h73", "embedded/security/cmm_wpa.c", max_lines=220)
    grep_tree(roots, out, "WPAValidateRSNIE", "h73", r"\bWPAValidateRSNIE\b")
    dump_win(roots, out, "cmm_wpa.c wpa_rsne_sanity", "h73", "embedded/security/cmm_wpa.c", 2980, 3106)
    dump_win(roots, out, "cmm_wpa.c WpaEAPOLKeyAction KeyAck=0", "c73", "embedded/security/cmm_wpa.c", 7675, 7770)

    # 2. owe.c init_owe_group / deinit_owe_group + EXT_ECDH_PARAMETER_IE / OWE_INFO definitions
    dump_win(roots, out, "owe.c init/deinit_owe_group", "h73", "embedded/security/owe.c", 320, 356)
    dump_win(roots, out, "owe.c deinit_owe_group", "h73", "embedded/security/owe.c", 416, 450)
    dump_win(roots, out, "owe_cmm.h top", "h73", "embedded/include/security/owe_cmm.h", 1, 50)
    grep_tree(roots, out, "EXT_ECDH_PARAMETER_IE def", "h73", r"EXT_ECDH_PARAMETER_IE")

    # 3. sae.c h72->h73 diff + delete_sae_instance + ap.c:3710 caller
    dump_diff(roots, out, "sae.c 7672->7673", "h72", "h73", "embedded/security/sae.c", max_lines=220)
    dump_win(roots, out, "sae.c delete_sae_instance", "h73", "embedded/security/sae.c", 320, 375)
    dump_win(roots, out, "ap.c delete_saeinstance_entry caller", "h73", "embedded/ap/ap.c", 3695, 3735)

    # 4. ap_sec.c RTMPSearchPMKIDCache / RTMPValidatePMKIDCache + PMKCachePeriod + cmm_sec.c store/is_pmkid_cache + MAX_LEN_OF_RSNXEIE
    dump_win(roots, out, "ap_sec.c Search/Validate PMKIDCache", "h73", "embedded/ap/ap_sec.c", 1225, 1340)
    grep_tree(roots, out, "PMKCachePeriod", "h73", r"\bPMKCachePeriod\b")
    dump_win(roots, out, "cmm_sec.c store/is_pmkid_cache", "h73", "embedded/security/cmm_sec.c", 3715, 3775)
    grep_tree(roots, out, "MAX_LEN_OF_RSNXEIE / rsnxe_ie", "h73", r"MAX_LEN_OF_RSNXEIE|rsnxe_ie\[")

    # 5. ap_mgmt_assoc.c: IE_VENDOR_SPECIFIC top, P8 Cross-BSS + PMF SAQ (L1720-2045), ap_peer_disassoc_action tail
    dump_win(roots, out, "ap_mgmt_assoc.c IE_VENDOR_SPECIFIC top", "h73", "embedded/fsm/ap_mgmt_assoc.c", 1020, 1065)
    dump_win(roots, out, "ap_mgmt_assoc.c Cross-BSS & PMF SAQ (h72)", "h72", "embedded/fsm/ap_mgmt_assoc.c", 1730, 2020)
    dump_win(roots, out, "ap_mgmt_assoc.c Cross-BSS & PMF SAQ (c73)", "c73", "embedded/fsm/ap_mgmt_assoc.c", 1775, 2050)
    dump_win(roots, out, "ap_mgmt_assoc.c ap_peer_disassoc_action tail", "h73", "embedded/fsm/ap_mgmt_assoc.c", 3685, 3770)

    # 6. ap_mgmt_auth.c: ap_peer_auth_req_at_idle_action L580-665 (h72/h73/c73) + SAE if/else L1100-1220 (h72/h73) + ap_peer_auth_confirm_action L1555-1620
    dump_win(roots, out, "ap_mgmt_auth.c auth_req top (h72)", "h72", "embedded/fsm/ap_mgmt_auth.c", 585, 655)
    dump_win(roots, out, "ap_mgmt_auth.c auth_req top (c73)", "c73", "embedded/fsm/ap_mgmt_auth.c", 585, 665)
    dump_win(roots, out, "ap_mgmt_auth.c SAE if/else (h72)", "h72", "embedded/fsm/ap_mgmt_auth.c", 1105, 1205)
    dump_win(roots, out, "ap_mgmt_auth.c SAE if/else (h73)", "h73", "embedded/fsm/ap_mgmt_auth.c", 1120, 1220)
    dump_win(roots, out, "ap_mgmt_auth.c auth_confirm (h73)", "h73", "embedded/fsm/ap_mgmt_auth.c", 1555, 1615)

    # 7. sta_mgmt_assoc.c: sta_search_pmkid_cache definition/usage & WDEV_TYPE_STA check
    grep_tree(roots, out, "sta_search_pmkid_cache", "h73", r"\bsta_search_pmkid_cache\b")

    # 8. Kernel compat: LINUX_VERSION_CODE / crypto/algapi.h / memzero_explicit usage in tree
    grep_tree(
        roots,
        out,
        "crypto_memneq/memzero_explicit/algapi",
        "h73",
        r"crypto/algapi\.h|crypto/utils\.h|crypto_memneq|memzero_explicit",
    )

    text = "\n".join(out) + "\n"
    written = write_paginated(text, args.out_dir, prefix="19_m5_final_anchors", max_bytes=args.max_bytes)
    print(f"Total lines={len(out)}, bytes={len(text.encode('utf-8'))}, parts={len(written)}")
    for path, size in written:
        print(f"  Wrote {path} ({size} bytes)")


if __name__ == "__main__":
    main()
