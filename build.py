#!/usr/bin/env python3
"""Validate chapter JSON data and build the self-contained Surgery Interactive Q-Bank HTML."""
import argparse
import glob
import json
import os
import re
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(ROOT, "data")
TEMPLATE_PATH = os.path.join(ROOT, "template.html")
DIST_PATH = os.path.join(ROOT, "index.html")
SAMPLE_DATA_PATH = os.path.join(ROOT, "work", "sample8.json")
SAMPLE_DIST_PATH = os.path.join(ROOT, "dist", "preview_sample8.html")

VALID_DG = {
    "esoph_narrow", "pud_vessels", "bariatric_ops", "liver_seg", "hcc_algo",
    "biliary_oj", "hernia_anat", "peds_gi", "ortho_neuro", "spinal_anesth",
}
VALID_TAGS = {"recon", "guide"}
FORBIDDEN_PHRASES = [
    "according to the source",
    "as per the source",
    "the key was changed",
    "key was corrected",
    "question was cancelled",
    "originally keyed",
    "wrong key",
]
BAD_DISTRACTOR_EXACT = {
    "incorrect", "incorrect.", "wrong", "wrong.", "not related", "not related.",
    "not applicable", "not applicable.", "false", "false.", "not true", "not true.",
    "not correct", "not correct.", "unrelated", "unrelated.",
}


def norm_q(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def validate_chapter(ch: dict, path_label: str = "") -> tuple[list[str], list[str], dict]:
    errors = []
    warnings = []
    req_ch = ("id", "title", "col", "topics", "qs")
    for k in req_ch:
        if k not in ch:
            errors.append(f"{path_label}: missing chapter key '{k}'")
    if errors:
        return errors, warnings, {}

    topics = ch["topics"]
    qs = ch["qs"]
    if not isinstance(topics, list) or not topics:
        errors.append(f"{path_label}: topics must be a non-empty list")
    if not isinstance(qs, list) or not qs:
        errors.append(f"{path_label}: qs must be a non-empty list")

    seen_exact = set()
    prev_n = prac_n = hy_n = recon_n = guide_n = dg_n = 0
    topic_counts = Counter()

    for idx, q in enumerate(qs):
        loc = f"{ch['id']}[{idx}]"
        for k in ("t", "q", "o", "a", "e", "x"):
            if k not in q:
                errors.append(f"{loc}: missing required field '{k}'")
        if any(k not in q for k in ("t", "q", "o", "a", "e", "x")):
            continue

        # Topic index
        t = q["t"]
        if not isinstance(t, int) or t < 0 or t >= len(topics):
            errors.append(f"{loc}: topic index t={t} out of range 0..{len(topics)-1}")
        else:
            topic_counts[t] += 1

        # Stem
        stem = q["q"]
        if not isinstance(stem, str) or len(stem.strip()) < 8:
            errors.append(f"{loc}: stem too short or invalid: {stem!r}")

        # Options & answer index
        opts = q["o"]
        a = q["a"]
        if not isinstance(opts, list) or len(opts) < 2 or len(opts) > 8:
            errors.append(f"{loc}: options length {len(opts) if isinstance(opts, list) else 'invalid'} must be 2..8")
            continue
        if not isinstance(a, int) or a < 0 or a >= len(opts):
            errors.append(f"{loc}: answer index a={a} out of range 0..{len(opts)-1}")
            continue
        # Check empty or duplicate options within same question
        n_opts = [norm_q(o) for o in opts]
        if any(not x for x in n_opts):
            errors.append(f"{loc}: contains empty option")
        if len(set(n_opts)) != len(n_opts):
            errors.append(f"{loc}: contains duplicate option text: {opts}")

        # Explanation e
        e = q["e"]
        if not isinstance(e, str) or len(e.strip()) < 25:
            errors.append(f"{loc}: explanation 'e' empty or too short ({len(e.strip()) if isinstance(e, str) else 0} chars)")
        else:
            el = e.lower()
            for fp in FORBIDDEN_PHRASES:
                if fp in el:
                    errors.append(f"{loc}: forbidden phrase '{fp}' in 'e'")

        # Distractor explanations x
        x = q["x"]
        if not isinstance(x, list) or len(x) != len(opts):
            errors.append(f"{loc}: 'x' length {len(x) if isinstance(x, list) else 'invalid'} != len(o)={len(opts)}")
        else:
            for oi, reason in enumerate(x):
                if oi == a:
                    if reason is not None:
                        errors.append(f"{loc}: x[{oi}] at answer index must be null, got {reason!r}")
                else:
                    if not isinstance(reason, str) or len(reason.strip()) < 10:
                        errors.append(f"{loc}: x[{oi}] must be a specific non-empty string, got {reason!r}")
                    else:
                        rl = reason.strip().lower()
                        if rl in BAD_DISTRACTOR_EXACT:
                            errors.append(f"{loc}: x[{oi}] uses generic forbidden text {reason!r}")
                        for fp in FORBIDDEN_PHRASES:
                            if fp in rl:
                                errors.append(f"{loc}: forbidden phrase '{fp}' in x[{oi}]")

        # Optional fields validation
        if "p" in q:
            if q["p"] != 1:
                errors.append(f"{loc}: optional 'p' should be 1 or omitted, got {q['p']!r}")
            else:
                prev_n += 1
        else:
            prac_n += 1

        if "s" in q:
            if not isinstance(q["s"], str) or not q["s"].strip():
                errors.append(f"{loc}: optional 's' must be non-empty string or omitted")
            elif q.get("p") == 1 and "MOCK" in q["s"].upper() and not re.search(r"202[0-9]\s+(?:Final|Nov|May|Mar|Aug|Jul|Oct|Feb|A1|A2|B1|B2)", q["s"]):
                warnings.append(f"{loc}: p=1 has mock-only session string '{q['s']}'")

        if "hy" in q:
            if q["hy"] != 1:
                errors.append(f"{loc}: optional 'hy' should be 1 or omitted, got {q['hy']!r}")
            else:
                hy_n += 1

        if "tag" in q:
            if q["tag"] not in VALID_TAGS:
                errors.append(f"{loc}: invalid tag {q['tag']!r}, must be in {VALID_TAGS}")
            elif q["tag"] == "recon":
                recon_n += 1
            elif q["tag"] == "guide":
                guide_n += 1

        if "dg" in q:
            if q["dg"] not in VALID_DG:
                errors.append(f"{loc}: unknown diagram key '{q['dg']}'")
            else:
                dg_n += 1

        if "im" in q:
            if not isinstance(q["im"], list) or not q["im"]:
                errors.append(f"{loc}: 'im' must be non-empty list or omitted")

        # Exact duplicate check within chapter
        sig = (norm_q(stem), tuple(sorted(n_opts)))
        if sig in seen_exact:
            errors.append(f"{loc}: exact duplicate within chapter: {stem[:80]}")
        seen_exact.add(sig)

        # Check unknown keys
        allowed_keys = {"t", "q", "o", "a", "e", "x", "p", "s", "hy", "tag", "dg", "im"}
        extra_keys = set(q.keys()) - allowed_keys
        if extra_keys:
            errors.append(f"{loc}: unexpected keys {extra_keys}")

    # Optional essays validation
    es_list = ch.get("es", [])
    if not isinstance(es_list, list):
        errors.append(f"{path_label}: 'es' must be a list if present")
        es_list = []
    seen_es = set()
    for eidx, eq in enumerate(es_list):
        eloc = f"{ch['id']}.es[{eidx}]"
        for k in ("t", "q", "ans"):
            if k not in eq:
                errors.append(f"{eloc}: missing required essay field '{k}'")
        if any(k not in eq for k in ("t", "q", "ans")):
            continue
        et = eq["t"]
        if not isinstance(et, int) or et < 0 or et >= len(topics):
            errors.append(f"{eloc}: topic index t={et} out of range 0..{len(topics)-1}")
        if not isinstance(eq["q"], str) or len(eq["q"].strip()) < 10:
            errors.append(f"{eloc}: essay stem too short")
        if not isinstance(eq["ans"], list) or not eq["ans"] or not all(isinstance(x, str) and x.strip() for x in eq["ans"]):
            errors.append(f"{eloc}: essay 'ans' must be non-empty list of strings")
        extra_ek = set(eq.keys()) - {"t", "q", "ans", "p", "s", "hy"}
        if extra_ek:
            errors.append(f"{eloc}: unexpected essay keys {extra_ek}")
        esig = (norm_q(eq["q"]), norm_q(" ".join(eq["ans"])))
        if esig in seen_es:
            errors.append(f"{eloc}: duplicate essay within chapter: {eq['q'][:70]}")
        seen_es.add(esig)

    stats = {
        "id": ch["id"],
        "title": ch["title"],
        "total": len(qs),
        "prev": prev_n,
        "prac": prac_n,
        "hy": hy_n,
        "recon": recon_n,
        "guide": guide_n,
        "dg": dg_n,
        "es": len(es_list),
        "topics": dict(topic_counts),
    }
    return errors, warnings, stats


def load_all_chapters() -> list[dict]:
    files = sorted(glob.glob(os.path.join(DATA_DIR, "*.json")))
    chapters = []
    for f in files:
        chapters.append(json.load(open(f, encoding="utf-8")))
    return chapters


def validate_all(chapters: list[dict]) -> tuple[list[str], list[str], list[dict]]:
    all_errors = []
    all_warnings = []
    all_stats = []
    seen_ids = set()
    seen_global = {}

    for ch in chapters:
        cid = ch.get("id", "?")
        if cid in seen_ids:
            all_errors.append(f"Duplicate chapter id: {cid}")
        seen_ids.add(cid)
        errs, warns, st = validate_chapter(ch, cid)
        all_errors.extend(errs)
        all_warnings.extend(warns)
        all_stats.append(st)

        for idx, q in enumerate(ch.get("qs", [])):
            sig = (norm_q(q.get("q", "")), tuple(sorted(norm_q(o) for o in q.get("o", []))))
            if sig in seen_global:
                all_errors.append(f"Cross-chapter exact duplicate: {cid}[{idx}] == {seen_global[sig]} | {q['q'][:70]}")
            else:
                seen_global[sig] = f"{cid}[{idx}]"

    return all_errors, all_warnings, all_stats


def build_html(chapters: list[dict], out_path: str):
    if not os.path.exists(TEMPLATE_PATH):
        raise FileNotFoundError(f"Missing template: {TEMPLATE_PATH}")
    tpl = open(TEMPLATE_PATH, encoding="utf-8").read()
    if "__DATA__" not in tpl:
        raise ValueError("template.html does not contain __DATA__ placeholder")
    data_json = json.dumps(chapters, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    html = tpl.replace("__DATA__", data_json, 1)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    open(out_path, "w", encoding="utf-8").write(html)
    return len(html)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", help="Validate a single chapter JSON file")
    ap.add_argument("--check-all", action="store_true", help="Validate all chapter JSONs in data/")
    ap.add_argument("--sample", action="store_true", help="Build 8-question sample preview HTML")
    ap.add_argument("--out", default=DIST_PATH, help="Output HTML path")
    args = ap.parse_args()

    if args.check:
        ch = json.load(open(args.check, encoding="utf-8"))
        errs, warns, st = validate_chapter(ch, os.path.basename(args.check))
        for w in warns:
            print("WARN:", w)
        for e in errs:
            print("ERR:", e)
        print(
            f"CHECK {st.get('title','?')}: {st.get('total',0)} Q "
            f"(Prev={st.get('prev',0)}, Prac={st.get('prac',0)}, HY={st.get('hy',0)}, "
            f"recon={st.get('recon',0)}, guide={st.get('guide',0)}, dg={st.get('dg',0)}) "
            f"| errors={len(errs)} warnings={len(warns)}"
        )
        sys.exit(1 if errs else 0)

    if args.sample:
        chapters = json.load(open(SAMPLE_DATA_PATH, encoding="utf-8"))
        errs, warns, stats = validate_all(chapters)
        for w in warns:
            print("WARN:", w)
        for e in errs:
            print("ERR:", e)
        if errs:
            sys.exit(1)
        out = args.out if args.out != DIST_PATH else SAMPLE_DIST_PATH
        nbytes = build_html(chapters, out)
        tot = sum(s["total"] for s in stats)
        print(f"BUILT SAMPLE: {out} ({nbytes:,} bytes, {len(chapters)} chapters, {tot} questions)")
        return

    chapters = load_all_chapters()
    errs, warns, stats = validate_all(chapters)
    for w in warns:
        print("WARN:", w)
    for e in errs:
        print("ERR:", e)
    tot = sum(s["total"] for s in stats)
    tot_p = sum(s["prev"] for s in stats)
    tot_pr = sum(s["prac"] for s in stats)
    tot_hy = sum(s["hy"] for s in stats)
    tot_rc = sum(s["recon"] for s in stats)
    tot_gd = sum(s["guide"] for s in stats)
    tot_dg = sum(s["dg"] for s in stats)
    tot_es = sum(s.get("es", 0) for s in stats)
    print(
        f"AUDIT ALL ({len(chapters)} chapters): {tot} Q "
        f"(Prev={tot_p}, Prac={tot_pr}, HY={tot_hy}, recon={tot_rc}, guide={tot_gd}, dg={tot_dg}) "
        f"| {tot_es} Essays | errors={len(errs)} warnings={len(warns)}"
    )
    if errs:
        sys.exit(1)
    if not args.check_all:
        nbytes = build_html(chapters, args.out)
        print(f"BUILT FULL Q-BANK: {args.out} ({nbytes:,} bytes)")


if __name__ == "__main__":
    main()
