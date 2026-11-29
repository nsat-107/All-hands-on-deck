#!/usr/bin/env python3
"""Resolve the privacy-relevant reachability paths in a static_analysis.py report
to the exact framework APIs involved (source callee, sink callee, Settings key).

For each example path (source-bearing method -> ... -> sink-bearing method) the
first and last method bodies are read from apktool smali and every invoke whose
callee matches a TAINT_SOURCES / TAINT_SINKS pattern is listed. For
Settings$Secure.getString the const-string keys in the same method are listed,
which tells whether the "device_id" source is ANDROID_ID or an unrelated setting.

usage: resolve_privacy_paths.py <report.json> <decompiled_root> <out.json> [app ...]
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from static_analysis import TAINT_SOURCES, TAINT_SINKS, PRIVACY_SOURCE_LABELS  # noqa: E402

SIG = re.compile(r"^(L[^;]+;)->([^(]+)(\(.*)$")


def method_body(root, sig, cache={}):
    m = SIG.match(sig.replace(" ", ""))
    if not m:
        return None, None
    cls, name, desc = m.groups()
    rel = cls[1:-1] + ".smali"
    for sd in sorted(root.glob("smali*")):
        f = sd / rel
        if f.exists():
            break
    else:
        return None, None
    if f not in cache:
        cache[f] = f.read_text(errors="replace")
    txt = cache[f]
    for mm in re.finditer(r"^\.method [^\n]*?\b" + re.escape(name) + re.escape(desc) + r"\n(.*?)^\.end method",
                          txt, re.S | re.M):
        return mm.group(1), str(f.relative_to(root))
    return None, str(f.relative_to(root))


def callees(body, table, label=None):
    out = []
    for line in body.splitlines():
        line = line.strip()
        if not line.startswith("invoke-"):
            continue
        callee = line.split(", ")[-1] if ", L" in line or ", [" in line else line.split()[-1]
        for lab, pats in table.items():
            if label and lab != label:
                continue
            for p in pats:
                if p in callee:
                    out.append((lab, callee))
    return sorted(set(out))


def settings_keys(body):
    if "Settings$Secure;->getString" not in body and "Settings$System;->getString" not in body:
        return []
    return sorted(set(re.findall(r'const-string(?:/jumbo)? \w+, "([a-z_]{3,40})"', body)))


def owner(sig):
    parts = sig[1:].split(";")[0].split("/")
    return "/".join(parts[:3]) if len(parts) > 2 else "(obfuscated)"


def main():
    rep, root, out = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    only = set(sys.argv[4:])
    res = {}
    for r in json.load(open(rep)):
        app = r["apk_file"].split(".")[0]
        if only and app not in only:
            continue
        rows = []
        for c in r["taint_chains"]:
            if c["source_label"] not in PRIVACY_SOURCE_LABELS:
                continue
            p = c["path"]
            sb, sfile = method_body(root / app, p[0])
            kb, kfile = method_body(root / app, p[-1])
            rows.append({
                "pair": f"{c['source_label']}->{c['sink_label']}", "depth": c["depth"],
                "source_method": p[0], "source_owner": owner(p[0]), "source_file": sfile,
                "source_apis": [x[1] for x in callees(sb or "", TAINT_SOURCES, c["source_label"])],
                "settings_keys": settings_keys(sb or ""),
                "sink_method": p[-1], "sink_owner": owner(p[-1]),
                "sink_apis": [x[1] for x in callees(kb or "", TAINT_SINKS, c["sink_label"])],
                "path": p,
            })
        res[app] = {"summary": r["taint_chain_summary"], "privacy_pkgs": r["taint_privacy_source_packages"],
                    "examples": rows}
    json.dump(res, open(out, "w"), indent=1)
    for app, v in res.items():
        print(f"\n##### {app}")
        for x in v["examples"]:
            print(f"{x['pair']:28s} d={x['depth']} SRC {x['source_owner']:22s} {x['source_method'][:80]}")
            print(f"{'':33s} src_api={[a.split('->')[1][:45] for a in x['source_apis']]} keys={x['settings_keys'][:6]}")
            print(f"{'':33s} SINK {x['sink_owner']:20s} {x['sink_method'][:70]} sink_api={[a.split('->')[1][:30] for a in x['sink_apis']][:3]}")


if __name__ == "__main__":
    main()
