#!/usr/bin/env python3
"""Summarise privacy_hooks.js output (raw/<app>_frida/frida.log).

For each runtime source event (location / identifier read) report the API, the
first non-framework frame (code owner) and the phase window; for each sink event
(log / SQLite / SharedPreferences write that contained a watched value) report
the sink API, matched value type, storage target and owner.

usage: analyze_frida.py <app>_frida [...]
"""
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

RAW = Path(__file__).resolve().parent / "raw"
LIB = [("com.inmobi", "InMobi ads SDK"), ("com.applovin", "AppLovin ads SDK"), ("com.vungle", "Vungle ads SDK"),
       ("com.amazon.device.ads", "Amazon ads SDK"), ("com.amazon.identity", "Amazon identity SDK"),
       ("com.google.android.gms.ads", "Google Mobile Ads SDK"), ("com.google.android.gms", "Google Play services client"),
       ("com.google.firebase", "Firebase SDK"), ("com.facebook", "Facebook SDK"), ("com.appsflyer", "AppsFlyer SDK"),
       ("com.clevertap", "CleverTap SDK"), ("com.huawei", "Huawei SDK"), ("com.pgl", "Pangle/ByteDance SDK"),
       ("com.bytedance", "ByteDance SDK"), ("com.apm", "ByteDance APM SDK"), ("androidx.", "AndroidX library"),
       ("com.mxtech", "MX Player (first-party)"), ("com.mxplay", "MX Player (first-party)"),
       ("studio.scillarium", "OTT Navigator (first-party)"), ("com.ottplay", "Televizo (first-party)"),
       ("se.hedekonsult", "Sparkle (first-party)"), ("com.unity3d", "Unity Ads SDK"), ("com.ironsource", "ironSource SDK"),
       ("com.mbridge", "Mintegral SDK"), ("com.fyber", "Fyber SDK"), ("com.iab.omid", "IAB OM SDK")]


def owner_label(frame, stack):
    for f in [frame] + list(stack):
        for p, lab in LIB:
            if f.startswith(p):
                return lab
    m = re.match(r"([a-zA-Z0-9_$]+)\.", frame or "")
    return "obfuscated (" + (frame or "?").split("(")[0][:60] + ")"


def main():
    for run in sys.argv[1:]:
        p = RAW / run / "frida.log"
        if not p.exists():
            print(run, "no frida.log"); continue
        ev = []
        for line in open(p, errors="replace"):
            if line.startswith("EVT "):
                try:
                    ev.append(json.loads(line[4:]))
                except json.JSONDecodeError:
                    pass
        meta = json.loads((RAW / run / "meta.json").read_text()) if (RAW / run / "meta.json").exists() else {}
        print(f"\n######## {run}: {len(ev)} events; hooks: "
              f"{sum(1 for l in open(p, errors='replace') if l.startswith('HOOKED'))} ok, "
              f"{sum(1 for l in open(p, errors='replace') if l.startswith('NOHOOK'))} missing")
        src = defaultdict(set)
        for e in ev:
            if e["kind"] == "source":
                src[(e["api"], owner_label(e["owner"], e["stack"]))].add(e["owner"].split("(")[0])
        print("-- SOURCES (api | code owner | #distinct call sites)")
        for (api, own), sites in sorted(src.items()):
            print(f"   {api:45s} | {own:32s} | {len(sites)}  e.g. {sorted(sites)[0][:80]}")
        print("-- SINKS with a watched value")
        sinks = [e for e in ev if e["kind"] == "sink"]
        if not sinks:
            print("   none")
        for e in sinks:
            print(f"   {e['api']:32s} match={e.get('match')} owner={owner_label(e['owner'], e['stack'])} "
                  f"target={e.get('db') or e.get('key') or e.get('tag')} :: {(e.get('msg') or e.get('values') or e.get('sql') or e.get('value') or '')[:140]}")
        json.dump({"events": ev, "meta_phases": meta.get("phases")}, open(RAW / run / "frida_events.json", "w"), indent=1)


if __name__ == "__main__":
    main()
