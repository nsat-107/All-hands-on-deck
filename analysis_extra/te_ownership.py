#!/usr/bin/env python3
"""Ownership labelling of third-party endpoints (TE, Table 5 right panel).

For every hostname in `unknown_api_servers` of a static_analysis.py report,
assign one ownership category using, in order:
  1. hostname validity (public-suffix list): non-routable placeholders and
     string-parsing artefacts (e.g. "default.url", "www.css") are labelled
     "Placeholder/invalid";
  2. explicit rules on the registrable domain (RULES below; the app's own
     developer domains in DEVELOPER_DOMAINS);
  3. for the remainder, passive evidence only: DNS resolution, the origin AS of
     the first address (Team Cymru DNS interface), and the RDAP registrant
     organisation of the registrable domain (via rdap.org). No request is sent
     to the endpoint itself.

usage: te_ownership.py <report.json> <out_prefix> [--population ded=a,b,..]
Writes <out_prefix>.csv (one row per app x hostname) and <out_prefix>_summary.json.
"""
import csv, json, os, subprocess, sys, time, urllib.request
from collections import Counter, defaultdict

import tldextract

EXTRACT = tldextract.TLDExtract(suffix_list_urls=())   # bundled PSL snapshot, no fetch

CATEGORIES = [
    "Developer", "Platform/OS vendors", "Cloud/CDN", "Media services",
    "IPTV/EPG services", "Auth/identity", "Social/payments",
    "Namespace/spec URLs", "Ad/tracking (unlisted)", "Unattributed",
    "Placeholder/invalid",
]

# app (report file stem) -> registrable domains operated by the app's developer
DEVELOPER_DOMAINS = {
    "mxplayer": {"mxplay.com", "mxplayer.in", "mxtakatak.com", "mchannel.me"},
    "emby": {"emby.media", "mb3admin.com", "mediabrowser.github.io"},
    "vlc": {"videolan.org"},
    "kobi": {"kodi.tv", "xbmc.org"},
    "jellyfin": {"jellyfin.org"},
    "sparkle": {"hedekonsult.se", "hedekonsult.com"},
    "ottnavigator": {"ottnavigator.com", "scillarium.studio"},
    "televizo": {"televizo.net", "ottplay.com"},
    "tivimate": {"tivimate.com"},
    "perfectplayer": {"leuco.app", "taulab.com"},
}

# (category, registrable domains or hostname suffixes). First match wins.
RULES = [
    ("Namespace/spec URLs", [
        "w3.org", "xml.org", "xmlpull.org", "purl.org", "ns.adobe.com", "dashif.org", "aomedia.org",
        "schemas.microsoft.com", "schemas.xmlsoap.org", "schemas.android.com", "developer.apple.com",
        "exoplayer.dev", "ktor.io", "slf4j.org", "netty.io", "eclipse.org", "gnu.org", "openssl.org",
        "bouncycastle.org", "ietf.org", "protobuf.dev", "specs.openid.net", "iabtechnologylab.com",
        "youtrack.jetbrains.com", "loopj.com", "ccil.org", "developers.facebook.com", "github.io",
        "releases.ubuntu.com", "crbug.com", "javax.xml.xmlconstants", "wiki.labcollab.net",
    ]),
    ("Ad/tracking (unlisted)", [
        "applvn.com", "applov.in", "vungle.com", "pangle.io", "pangleglobal.com", "isnssdk.com",
        "sgsnssdk.com", "bytegoofy.com", "i18n-pglstatp.com", "ibytedtos.com", "tiktokcdn.com",
        "2mdn.net", "googletagservices.com", "googletagmanager.com", "googleadservices.com",
        "googlemobileads.com", "mediation.goog", "googlemobileadssdk.page.link", "amazon-adsystem.com",
        "advertising.a2z.com", "advertising.amazon.dev", "inner-active.mobi", "fyber.com",
        "inmobicdn.net", "rubiconproject.com", "adnxs.com", "scorecardresearch.com", "onelink.me",
        "admob-gmats.uc.r.appspot.com", "airbrakeapp.com", "appcenter.ms",
        "mobile.events.data.microsoft.com", "zqtk.net", "spadsync.com",
    ]),
    ("Auth/identity", [
        "microsoftonline.com", "microsoftonline.de", "microsoftonline.us", "partner.microsoftonline.cn",
        "login.live.com", "login.windows.net", "login.windows-ppe.net", "login.yahoo.com",
        "accounts.google.com", "recaptcha.net",
    ]),
    ("Social/payments", [
        "facebook.com", "twitter.com", "linkedin.com", "paypal.com", "getsimpl.com",
    ]),
    ("Media services", [
        "opensubtitles.com", "opensubtitles.org", "plex.tv", "hdhomerun.com", "dvblogic.com",
        "youtube.com", "ytimg.com", "gaana.com", "primevideo.com", "amazonvideo.com",
        "prime-video.amazon.dev", "aiv-delivery.net", "aiv-cdn.net", "goodgame.ru",
    ]),
    ("Cloud/CDN", [
        "cloudfront.net", "amazonaws.com", "aws-static-hosting.com", "akamaihd.net", "akamaized.net",
        "fastly.net", "azureedge.net", "githubusercontent.com", "appspot.com", "media-amazon.com",
        "github.com",
    ]),
    ("Platform/OS vendors", [
        "google.com", "g.co", "goo.gl", "goo.gle", "android.com", "gvt1.com", "gvt1-cn.com",
        "googleusercontent.com", "googleapis.com", "gstatic.com", "apple.com", "microsoft.com",
        "amazon.com", "amazon.ca", "amazon.co.jp", "amazon.co.uk", "amazon.com.au", "amazon.com.br",
        "amazon.com.mx", "amazon.de", "amazon.es", "amazon.fr", "amazon.in", "amazon.it", "amazon.nl",
        "amazon.se", "amazon-customtabtest.com", "samsungapps.com", "huawei.com", "rustore.ru",
        "teams.microsoft.com", "jetbrains.com",
    ]),
]

# IPTV / EPG provider services identified from RDAP/DNS and the hostnames themselves
IPTV_EPG = {"itv.live", "kinoshka.tv", "tvclub.us", "ukrainske.tv", "myott.tv", "ishara.tv",
            "tvshka.net", "it999.ru", "g-cdn.app", "rutv.aws-static-hosting.com"}

PLACEHOLDER_HOSTS = {"default.url", "go.home", "iptv.local", "some.host", "android.asset",
                     "localhost", "example.com", "www.example.com"}


def registrable(host):
    e = EXTRACT(host)
    return (e.domain + "." + e.suffix) if e.suffix and e.domain else None, e


def match(host, patterns):
    return next((p for p in patterns if host == p or host.endswith("." + p)), None)


def dns_a(host):
    try:
        out = subprocess.run(["dig", "+short", "+time=3", "+tries=1", "A", host],
                             capture_output=True, text=True, timeout=10).stdout.split()
        return [x for x in out if x.count(".") == 3 and x.replace(".", "").isdigit()]
    except Exception:
        return []


def asn_org(ip):
    try:
        rev = ".".join(reversed(ip.split(".")))
        o = subprocess.run(["dig", "+short", "TXT", f"{rev}.origin.asn.cymru.com"],
                           capture_output=True, text=True, timeout=10).stdout.strip().strip('"')
        asn = o.split("|")[0].strip().split()[0] if o else ""
        if not asn:
            return ""
        n = subprocess.run(["dig", "+short", "TXT", f"AS{asn}.asn.cymru.com"],
                           capture_output=True, text=True, timeout=10).stdout.strip().strip('"')
        return f"AS{asn} " + (n.split("|")[-1].strip() if n else "")
    except Exception:
        return ""


def rdap_registrant(domain):
    try:
        req = urllib.request.Request(f"https://rdap.org/domain/{domain}",
                                     headers={"Accept": "application/rdap+json", "User-Agent": "rdap-client"})
        with urllib.request.urlopen(req, timeout=15) as r:
            d = json.load(r)
    except Exception as ex:
        return f"(rdap unavailable: {type(ex).__name__})"
    orgs = []
    for ent in d.get("entities", []):
        roles = ent.get("roles", [])
        if "registrant" not in roles:
            continue
        for item in (ent.get("vcardArray") or [None, []])[1]:
            if item[0] in ("org", "fn") and isinstance(item[3], str):
                orgs.append(item[3])
    return "; ".join(dict.fromkeys(orgs)) or "(registrant redacted)"


def label(app, host, cache):
    reg, e = registrable(host)
    if host in PLACEHOLDER_HOSTS or reg is None:
        return "Placeholder/invalid", "no public suffix / placeholder host", {}
    if e.domain == "www":
        return "Placeholder/invalid", "string-parsing artefact (www.<tld>)", {}
    if reg in DEVELOPER_DOMAINS.get(app, set()) or match(host, DEVELOPER_DOMAINS.get(app, set())):
        return "Developer", f"developer domain of {app}", {}
    if match(host, IPTV_EPG) or reg in IPTV_EPG:
        return "IPTV/EPG services", "IPTV/EPG provider hostname", {}
    for cat, pats in RULES:
        p = match(host, pats)
        if p:
            return cat, f"rule: {p}", {}
    # passive evidence for the remainder
    if host not in cache:
        ips = dns_a(host)
        cache[host] = {"dns_a": ips[:3], "asn": asn_org(ips[0]) if ips else "",
                       "rdap": rdap_registrant(reg)}
        time.sleep(0.5)
    ev = cache[host]
    return "Unattributed", "no rule; see dns/asn/rdap", ev


def main():
    report, out = sys.argv[1], sys.argv[2]
    ded = set()
    for a in sys.argv[3:]:
        if a.startswith("--population"):
            continue
        if a.startswith("ded="):
            ded = set(a[4:].split(","))
    cache_path = out + "_lookup_cache.json"
    cache = json.load(open(cache_path)) if os.path.exists(cache_path) else {}
    rows = []
    for r in json.load(open(report)):
        app = os.path.splitext(r["apk_file"])[0]
        pop = "Ded." if app in ded else "GP"
        for host in r.get("unknown_api_servers", []):
            cat, why, ev = label(app, host, cache)
            rows.append({"app": app, "population": pop, "hostname": host, "category": cat,
                         "basis": why, "dns_a": " ".join(ev.get("dns_a", [])),
                         "origin_as": ev.get("asn", ""), "rdap_registrant": ev.get("rdap", "")})
    json.dump(cache, open(cache_path, "w"), indent=1)
    with open(out + ".csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    summ = defaultdict(Counter)
    for x in rows:
        summ[x["population"]][x["category"]] += 1
    table = {c: {p: summ[p][c] for p in ("Ded.", "GP")} for c in CATEGORIES}
    tot = len(rows)
    for c in CATEGORIES:
        table[c]["Total"] = table[c]["Ded."] + table[c]["GP"]
        table[c]["Pct"] = round(100 * table[c]["Total"] / tot, 1) if tot else 0
    json.dump({"total": tot, "by_population": {p: sum(summ[p].values()) for p in ("Ded.", "GP")},
               "table": table}, open(out + "_summary.json", "w"), indent=1)
    print(json.dumps(table, indent=1))
    print("total", tot)


if __name__ == "__main__":
    main()
