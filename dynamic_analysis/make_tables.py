#!/usr/bin/env python3
"""Build the per-app dynamic-analysis table and group aggregates (markdown + JSON)
from results/summary.json, joined with the static report (Table 4/5 metrics).

usage: make_tables.py   -> results/dynamic_table.md, results/dynamic_groups.json
"""
import json
import statistics as st
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
LETTER = {"tivimate": "A", "ottnavigator": "B", "mxplayer": "C", "televizo": "D", "perfectplayer": "E",
          "kobi": "F", "sparkle": "G", "jellyfin": "H", "vlc": "I", "emby": "J"}
DED = {"tivimate", "ottnavigator", "televizo", "perfectplayer", "sparkle"}


def group(app):
    return "Dedicated" if app in DED else ("General-purpose" if app in LETTER else "Baseline")


def row(s):
    cats = s["hosts_by_category"]
    leaks = {tuple(x) for x in s["leaks"]}
    aaid = sorted({h for k, h in s["leak_hosts"] if k.startswith("aaid")})
    ssaid = sorted({h for k, h in s["leak_hosts"] if k.startswith("ssaid")})
    loc = sorted({h for k, h in s["leak_hosts"] if k.startswith("location")})
    cfg = s["startup_config_fetches"]
    cfg_owners = sorted({c["category"] for c in cfg})
    return {
        "app": s["app"], "label": ("App-" + LETTER[s["app"]]) if s["app"] in LETTER else s["app"].replace("b_", ""),
        "group": group(s["app"]), "ok": s["install_ok"] and not s["exception"],
        "hosts": s["hosts"], "reg": s["reg_domains"], "startup_hosts": len(s["startup_hosts"]),
        "ad": cats.get("Advertising", 0), "analytics": cats.get("Analytics/telemetry", 0),
        "first_party": cats.get("First-party", 0), "iptv_epg": cats.get("IPTV/EPG", 0),
        "cfg_n": len({c["url"].split("?")[0] for c in cfg}), "cfg_owners": cfg_owners,
        "aaid_hosts": len(aaid), "ssaid_hosts": len(ssaid), "loc_hosts": len(loc),
        "aaid_list": aaid, "ssaid_list": ssaid, "loc_list": loc,
        "cleartext": s["cleartext_hosts"], "pinned_or_tls_fail": s["tls_fail_hosts"],
        "boot_started": s["boot_process_started"],
        "boot_component": (s["boot_start_lines"][0].split("for broadcast")[-1].strip() if s["boot_start_lines"] else ""),
        "boot_net": s["boot_network"], "sqlite": len(s["sqlite_files"]), "ext_db": len(s["external_db_files"]),
        "storage_hits": s["storage_hits"], "logcat_hits": s["logcat_hits"],
        "static_contacted_frac": s["static_vs_dynamic"]["static_contacted_frac"],
        "dyn_only": s["static_vs_dynamic"]["dynamic_only"],
    }


def agg(rows, name):
    rows = [r for r in rows if r["ok"]]
    n = len(rows)
    if not n:
        return {"group": name, "n": 0}
    med = lambda k: st.median([r[k] for r in rows])
    return {"group": name, "n": n, "median_hosts": med("hosts"), "median_reg": med("reg"),
            "median_startup_hosts": med("startup_hosts"),
            "apps_with_ad_hosts": sum(r["ad"] > 0 for r in rows), "median_ad_hosts": med("ad"),
            "apps_with_analytics": sum(r["analytics"] > 0 for r in rows),
            "apps_startup_config": sum(r["cfg_n"] > 0 for r in rows),
            "apps_aaid_sent": sum(r["aaid_hosts"] > 0 for r in rows),
            "apps_ssaid_sent": sum(r["ssaid_hosts"] > 0 for r in rows),
            "apps_location_sent": sum(r["loc_hosts"] > 0 for r in rows),
            "apps_cleartext": sum(bool(r["cleartext"]) for r in rows),
            "apps_restarted_after_boot": sum(r["boot_started"] for r in rows),
            "apps_net_after_boot": sum(r["boot_net"] for r in rows),
            "apps_sqlite": sum(r["sqlite"] > 0 for r in rows), "median_sqlite": med("sqlite"),
            "apps_ext_db": sum(r["ext_db"] > 0 for r in rows),
            "apps_iptv_epg_hosts": sum(r["iptv_epg"] > 0 for r in rows),
            "median_static_contacted_frac": st.median([r["static_contacted_frac"] or 0 for r in rows])}


def main():
    S = json.load(open(RES / "summary.json"))
    rows = sorted((row(s) for s in S), key=lambda r: ({"Dedicated": 0, "General-purpose": 1, "Baseline": 2}[r["group"]], r["label"]))
    hdr = ["App", "Grp", "Hosts", "Startup", "Ad", "Anlyt", "1st", "IPTV/EPG", "Cfg@start", "AAID→", "ANDROID_ID→",
           "Loc→", "Cleartext", "Boot restart", "Net@boot", "SQLite", "Static∩Dyn"]
    out = ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)]
    for r in rows:
        out.append("| " + " | ".join(str(x) for x in [
            r["label"], r["group"][:3], r["hosts"], r["startup_hosts"], r["ad"], r["analytics"], r["first_party"],
            r["iptv_epg"], r["cfg_n"], r["aaid_hosts"], r["ssaid_hosts"], r["loc_hosts"], len(r["cleartext"]),
            ("yes" if r["boot_started"] else "no"), ("yes" if r["boot_net"] else "no"), r["sqlite"],
            f"{(r['static_contacted_frac'] or 0)*100:.0f}%"]) + " |")
    groups = [agg([r for r in rows if r["group"] == g], g) for g in ("Dedicated", "General-purpose", "Baseline")]
    groups.append(agg([r for r in rows if r["group"] != "Baseline"], "Study (all 10)"))
    (RES / "dynamic_table.md").write_text("\n".join(out) + "\n")
    json.dump({"rows": rows, "groups": groups}, open(RES / "dynamic_groups.json", "w"), indent=1, default=str)
    print("\n".join(out))
    for g in groups:
        print(json.dumps(g))


if __name__ == "__main__":
    main()
