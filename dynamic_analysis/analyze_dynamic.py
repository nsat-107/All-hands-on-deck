#!/usr/bin/env python3
"""Summarise dynamic runs (raw/<app>/) produced by run_dynamic.py.

Attribution: the target app's UID is DNAT-ed (in the guest) to the second
mitmproxy listener (proxy port + 1), so flows on that port are the app's own.
Non-proxied app sockets come from the on-device /proc/net poller (netpoll*.txt)
and are named via DNS answers in the emulator pcap. Flows on the shared port
whose URL/body carries the package name are reported as "on behalf of" the app
(e.g. Firebase/GMS uploads made by Google Play services).

Outputs (dynamic_analysis/results/):
  summary.json, summary.csv          one row per app
  hosts.csv                          app x host x phase x category
  config_payloads/<app>.json         startup configuration responses (full)
  leaks.csv                          identifier / location occurrences in outbound traffic
  storage.csv                        on-device files: SQLite header, mode, SELinux label, contents hits

usage: analyze_dynamic.py [app ...]
"""
import csv
import hashlib
import io
import json
import re
import socket
import sqlite3
import struct
import sys
import tarfile
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

import dpkt
import tldextract

HERE = Path(__file__).resolve().parent
RAW, RES = HERE / "raw", HERE / "results"
EXT = tldextract.TLDExtract(suffix_list_urls=())
sys.path.insert(0, str(HERE.parent / "analysis_extra"))
import te_ownership as TE  # noqa: E402

LOCAL = {"10.0.2.2", "127.0.0.1", "localhost", "0.0.0.0", "10.0.2.15", "10.0.2.3", "iptv.local", "go.home", "some.host", "default.url"}
PHASES = ["startup", "explore", "playback", "background", "boot"]
LAT_RE, LON_RE = re.compile(r"12\.34[56]\d*"), re.compile(r"65\.43[12]\d*")

AD = ["doubleclick.net", "googlesyndication.com", "googleadservices.com", "admob.com", "googleads.g.doubleclick.net",
      "2mdn.net", "applovin.com", "applvn.com", "inmobi.com", "inmobicdn.net", "unityads.unity3d.com", "unity3d.com",
      "vungle.com", "chartboost.com", "ironsrc.com", "ironsrc.mobi", "supersonicads.com", "fyber.com",
      "inner-active.mobi", "adcolony.com", "amazon-adsystem.com", "criteo.com", "criteo.net", "pubmatic.com",
      "rubiconproject.com", "openx.net", "adnxs.com", "smaato.net", "rayjump.com", "mtgglobals.com", "pangle.io",
      "pangleglobal.com", "isnssdk.com", "byteoversea.com", "pglstatp-toutiao.com", "dbankcloud.com", "hicloud.com",
      "an.yandex.ru", "adfox.ru", "appodeal.com", "startappservice.com", "moatads.com", "adsafeprotected.com",
      "doubleverify.com", "imasdk.googleapis.com", "an.facebook.com", "spotxchange.com", "springserve.com",
      "freewheel.tv", "fwmrm.net", "yieldmo.com", "teads.tv", "taboola.com", "outbrain.com", "adsrvr.org",
      "liftoff.io", "mopub.com", "media.net", "33across.com", "indexww.com", "casalemedia.com", "bidswitch.net",
      "sharethrough.com", "triplelift.com", "lijit.com", "sovrn.com", "verve.com", "pubnative.net", "bidmachine.io",
      "mobilefuse.com", "vrtcal.com", "kargo.com", "gumgum.com", "aniview.com", "innovid.com", "tremorhub.com",
      "unrulymedia.com", "smartadserver.com", "adform.net", "yahoo.com", "advertising.com", "amazon-dsp",
      "ssp.yahoo.com", "zqtk.net", "spadsync.com", "googletagservices.com", "mediation.goog", "c.amazon-adsystem.com",
      "aax.amazon-adsystem.com", "adsystem", "brightline.tv", "tapjoy.com", "mintegral.com", "bytedance.com", "ttadsdk"]
ANALYTICS = ["app-measurement.com", "google-analytics.com", "firebaselogging.googleapis.com", "firebaselogging-pa.googleapis.com",
             "crashlytics.com", "firebase-settings.crashlytics.com", "appsflyer.com", "appsflyersdk.com", "adjust.com",
             "adjust.net.in", "branch.io", "kochava.com", "singular.net", "scorecardresearch.com", "comscore.com",
             "nielsen.com", "imrworldwide.com", "conviva.com", "mux.com", "litix.io", "newrelic.com", "nr-data.net",
             "sentry.io", "bugsnag.com", "instabug.com", "mixpanel.com", "amplitude.com", "segment.io", "segment.com",
             "braze.com", "appboy.com", "onesignal.com", "urbanairship.com", "airship.com", "clevertap-prod.com",
             "wzrkt.com", "mparticle.com", "omtrdc.net", "demdex.net", "2o7.net", "adobedtm.com", "heapanalytics.com",
             "optimizely.com", "launchdarkly.com", "statsig.com", "statsigapi.net", "datadoghq.com", "go-mpulse.net",
             "appcenter.ms", "mobile.events.data.microsoft.com", "in.appcenter.ms", "yandex.ru/metrika",
             "appmetrica.yandex.net", "mc.yandex.ru", "flurry.com", "facebook.com", "graph.facebook.com",
             "airbrakeapp.com", "embrace.io", "bitmovin.com", "youbora.com", "npaw.com", "akamaihd.net/ma",
             "tealiumiq.com", "tiqcdn.com", "qualtrics.com", "usabilla.com", "apptimize.com", "split.io",
             "apm.insight", "snssdk.com", "redfast.com", "zijieapi.com", "byteoversea.net", "appcenter", "firebase-perf",
             "firebaseperformance", "mobileapptracking.com", "tune.com", "inmobi.com/metrics"]
PLATFORM = ["googleapis.com", "gstatic.com", "google.com", "gvt1.com", "gvt2.com", "googleusercontent.com",
            "android.com", "googlevideo.com", "ggpht.com", "youtube.com", "ytimg.com", "firebaseio.com",
            "firebaseapp.com", "app.goo.gl", "page.link", "amazon.com", "amazonvideo.com", "media-amazon.com",
            "microsoft.com", "apple.com", "huawei.com", "samsung.com", "samsungapps.com", "samsungcloud.com",
            "recaptcha.net", "cloudflare-dns.com", "dns.google"]
CDN = ["cloudfront.net", "amazonaws.com", "akamaized.net", "akamaihd.net", "akamai.net", "edgekey.net",
       "edgesuite.net", "fastly.net", "fastly.com", "fastlylb.net", "azureedge.net", "azurefd.net", "llnwd.net",
       "cdn77.org", "b-cdn.net", "bunnycdn", "cloudflare.com", "cloudflare.net", "github.com",
       "githubusercontent.com", "appspot.com", "herokuapp.com", "digitaloceanspaces.com", "jsdelivr.net",
       "unpkg.com", "cdnjs.cloudflare.com", "imgix.net", "vimeocdn.com", "jwpcdn.com", "brightcove", "bcbolt"]
FIRST_PARTY = {
    # MX Player is owned by Amazon (2024); its bundled Amazon video stack is treated as first-party
    "mxplayer": ["mxplay.com", "mxplayer.in", "mxtakatak.com", "mchannel.me", "mxplay.tv", "mxtech", "mx-player",
                 "amazonvideo.com", "video.a2z.com", "devices.a2z.com", "prime-video.amazon.dev", "atv-ext-fe.amazon.com",
                 "arcus-uswest.amazon.com", "api.amazon.in"],
    "emby": ["emby.media", "mb3admin.com"], "vlc": ["videolan.org", "videolan.net"], "kobi": ["kodi.tv", "xbmc.org"],
    "jellyfin": ["jellyfin.org"], "sparkle": ["hedekonsult.se", "hedekonsult.com"],
    "ottnavigator": ["ottnavigator.com", "scillarium.studio", "ottnav", "ott-nav.com"], "televizo": ["televizo.net", "ottplay.com", "televizo"],
    "tivimate": ["tivimate.com", "tvplayer"], "perfectplayer": ["leuco.app", "taulab.com", "leuco"],
    "b_pluto": ["pluto.tv", "plutotv", "plutostatic.tv", "paramount.com", "paramountplus.com", "cbsig.net", "cbsi.com", "cbsivideo.com"], "b_tubi": ["tubi.tv", "tubitv.com", "tubi.io", "adrise.tv"],
    "b_samsungtvplus": ["samsungtvplus", "samsung.com", "samsungcloud", "samsungqbe.com", "samsungacr.com", "samsungosp.com", "samsungads.com"],
    "b_roku": ["roku.com", "ravm.tv", "rokutime"], "b_xumo": ["xumo.com", "xumo.tv", "xumoplay"],
    "b_netflix": ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net", "netflix.net"],
    "b_disney": ["disneyplus.com", "bamgrid.com", "dssott.com", "disney-plus.net", "disney.com", "go.com", "disneystreaming.com", "registerdisney.go.com"],
    "b_peacock": ["peacocktv.com", "nbcuni.com", "nbcuniversal.com", "sky.com", "skyq", "skydrm", "nbcd.tv", "peacock"],
    "b_hulu": ["hulu.com", "hulustream.com", "huluim.com", "hulu.tv"],
    "b_prime": ["amazon.com", "primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "amazonvideo.com", "media-amazon.com", "a2z.com", "amazon.dev", "amazonaws.com"],
}
CONFIG_RE = re.compile(r"remote.?config|firebase:fetch|/config\b|/configs?/|config\.json|/settings\b|crashlytics.*settings|"
                       r"sdk-?config|/init\b|/bootstrap|/conf/|appconfig|/feature|/flags|/v\d+/sdk/config|/geo\b|"
                       r"ia-sdk-config|/getconfig|/app_config|startup", re.I)


_STATIC = None


def static_hosts(app, pkg):
    """Registrable domains of every URL the static extractor found (study or baseline report)."""
    global _STATIC
    if _STATIC is None:
        _STATIC = {}
        import glob
        files = [HERE.parent / "iptv_vulnerability_report.json"] + \
            [Path(f) for f in glob.glob(str(HERE.parent / "baseline-apks/work/out/static_B*.json"))]
        for f in files:
            try:
                for r in json.load(open(f)):
                    hs = set()
                    for u in r.get("all_extracted_urls", []):
                        m = re.match(r"[a-z]+://([^/:?#]+)", u.strip(), re.I)
                        if m:
                            hs.add(m.group(1).lower())
                    hs |= {h.lower() for k in ("ad_servers", "analytics_tracking_servers", "unknown_api_servers")
                           for h in r.get(k, [])}
                    _STATIC[r["package_name"]] = hs
            except Exception:
                pass
    return _STATIC.get(pkg, set())


def match(host, pats):
    return any(host == p or host.endswith("." + p) or (("." not in p) and p in host) or ("/" not in p and p in host and "." in p and host.endswith(p))
               for p in pats)


def category(app, host, url=""):
    h = (host or "").lower().strip(".")
    if h in LOCAL or h.startswith("10.0.2."):
        return "Local test server"
    if match(h, FIRST_PARTY.get(app, [])):
        return "First-party"
    if match(h, AD) or (url and re.search(r"/(ads?|adserver|bid|vast|vmap)\b", url, re.I) and match(h, ["inmobi.com", "applovin.com"])):
        return "Advertising"
    if match(h, ANALYTICS):
        return "Analytics/telemetry"
    if match(h, TE.IPTV_EPG) or re.search(r"epg|iptv|xmltv|m3u|stalker|xtream", h):
        return "IPTV/EPG"
    if match(h, CDN):
        return "CDN/Cloud"
    if match(h, PLATFORM):
        return "Platform (Google/OS)"
    for cat, pats in TE.RULES:
        if TE.match(h, pats):
            return {"Ad/tracking (unlisted)": "Advertising", "Cloud/CDN": "CDN/Cloud", "Platform/OS vendors": "Platform (Google/OS)",
                    "Media services": "Media services", "Auth/identity": "Auth/identity",
                    "Social/payments": "Social/payments"}.get(cat, "Other")
    return "Other"


def reg(host):
    e = EXT(host or "")
    return f"{e.domain}.{e.suffix}" if e.suffix and e.domain else (host or "")


def load_jsonl(p):
    out = []
    if p.exists():
        for line in open(p, errors="replace"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def hex_ip(h):
    if len(h) == 8:
        return socket.inet_ntoa(struct.pack("<I", int(h, 16)))
    if len(h) == 32:
        b = bytes.fromhex(h)
        words = [b[i:i + 4][::-1] for i in range(0, 16, 4)]
        raw = b"".join(words)
        if raw[:12] == b"\x00" * 10 + b"\xff\xff":
            return socket.inet_ntoa(raw[12:])
        return socket.inet_ntop(socket.AF_INET6, raw)
    return h


def parse_netpoll(p):
    """-> {(proto, ip, port)} of remote endpoints for the UID's sockets."""
    eps = set()
    if not p.exists():
        return eps
    for line in open(p, errors="replace"):
        f = line.split()
        if len(f) < 8 or ":" not in f[2]:
            continue
        rip, rport = f[2].split(":")
        ip, port = hex_ip(rip), int(rport, 16)
        if port == 0 or ip in ("0.0.0.0", "::"):
            continue
        proto = "udp" if len(f[0]) and f[3] in ("07",) else "tcp"
        eps.add((proto, ip, port))
    return eps


def pcap_dns(p):
    names = defaultdict(set)
    if not p.exists():
        return names
    try:
        with open(p, "rb") as fh:
            rd = dpkt.pcap.Reader(fh)
            for _, buf in rd:
                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                    ip = eth.data
                    if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.udp.UDP) or ip.data.sport != 53:
                        continue
                    dns = dpkt.dns.DNS(ip.data.data)
                    for an in dns.an:
                        if an.type == dpkt.dns.DNS_A:
                            names[socket.inet_ntoa(an.rdata)].add(an.name)
                except Exception:
                    continue
    except Exception:
        pass
    return names


def id_variants(ids):
    v = {}
    for k in ("aaid", "ssaid"):
        x = ids.get(k)
        if not x:
            continue
        v[k] = x
        for s in {x, x.upper(), x.replace("-", "")}:
            v[f"{k}:md5"] = v.get(f"{k}:md5") or hashlib.md5(x.encode()).hexdigest()
            v[f"{k}:sha1"] = v.get(f"{k}:sha1") or hashlib.sha1(x.encode()).hexdigest()
            v[f"{k}:sha256"] = v.get(f"{k}:sha256") or hashlib.sha256(x.encode()).hexdigest()
    return v


def find_leaks(text, idv):
    hits = []
    low = text.lower()
    for k, val in idv.items():
        if val.lower() in low:
            hits.append(k)
    if LAT_RE.search(text) and LON_RE.search(text):
        hits.append("location(lat+lon)")
    return hits


def storage(app, d, pkg, idv):
    rows = []
    modes = {}
    ft = d / "files.txt"
    if ft.exists():
        cur = ""
        for line in open(ft, errors="replace"):
            line = line.rstrip("\n")
            if line.endswith(":") and line.startswith("/"):
                cur = line[:-1]
                continue
            f = line.split()
            if len(f) >= 9 and f[0][0] in "-d":
                modes[cur + "/" + f[-1]] = (f[0], f[2], f[3], f[4])
    for tgz, root in ((d / "data.tgz", f"/data/data/"), (d / "ext.tgz", "/")):
        if not tgz.exists() or tgz.stat().st_size < 100:
            continue
        try:
            tf = tarfile.open(tgz)
        except Exception:
            continue
        for m in tf.getmembers():
            if not m.isfile():
                continue
            data = tf.extractfile(m).read()
            path = root + m.name if not m.name.startswith("/") else m.name
            is_sqlite = data[:16] == b"SQLite format 3\x00"
            looks_db = bool(re.search(r"\.(db|sqlite3?|realm)$", m.name)) or "/databases/" in m.name
            if not (is_sqlite or looks_db or "/shared_prefs/" in m.name):
                continue
            text = data.decode("latin-1")
            hits = find_leaks(text, idv)
            tables = []
            if is_sqlite and not m.name.endswith(("-journal", "-wal", "-shm")):
                with tempfile.NamedTemporaryFile(suffix=".db") as t:
                    t.write(data); t.flush()
                    try:
                        con = sqlite3.connect(t.name)
                        tables = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
                        con.close()
                    except Exception as e:
                        tables = [f"(error {e})"]
            mode = modes.get(path, ("", "", "", ""))
            rows.append({"app": app, "path": path, "size": len(data),
                         "kind": "sqlite" if is_sqlite else ("shared_prefs" if "/shared_prefs/" in m.name else "db-like(non-sqlite header)"),
                         "unencrypted_sqlite": is_sqlite, "mode": mode[0] or oct(m.mode), "owner": mode[1],
                         "selinux": mode[3] if mode[3].startswith("u:") else "",
                         "external": not path.startswith("/data/data/"), "tables": ";".join(tables[:30]),
                         "hits": ";".join(sorted(set(hits)))})
    return rows


def analyze(app):
    d = RAW / app
    meta = json.loads((d / "meta.json").read_text())
    pkg, kind = meta["pkg"], meta["kind"]
    pport = int(str(meta.get("proxy", "10.0.2.2:8080")).split(":")[-1] or 8080)
    aport = pport + 1
    ids = json.loads((d / "ids.json").read_text()) if (d / "ids.json").exists() else {}
    idv = id_variants(ids)
    flows = load_jsonl(d / "flows.jsonl")
    app_http = [f for f in flows if f["kind"] == "http" and f.get("lport") == aport and f.get("host") not in LOCAL]
    behalf = [f for f in flows if f["kind"] == "http" and f.get("lport") != aport and
              (pkg in (f.get("url") or "") or pkg in (f.get("req_body") or ""))]
    tls_fail = sorted({f.get("sni") for f in flows if f["kind"] == "tls_failed_client" and f.get("lport") == aport and f.get("sni")})
    hosts = defaultdict(lambda: defaultdict(int))     # host -> phase -> n
    for f in app_http:
        hosts[f["host"]][f["phase"]] += 1
    for f in flows:   # CONNECT tunnels whose TLS failed still name a destination
        if f["kind"] == "connect" and f.get("lport") == aport and f["host"] not in LOCAL:
            hosts[f["host"]][f["phase"]] += 0
    # non-proxied sockets of the UID
    dns = pcap_dns(d / "net.pcap")
    direct = []
    for name, ph in (("netpoll.txt", "run"), ("netpoll_boot.txt", "boot")):
        for proto, ip, port in parse_netpoll(d / name):
            if ip in LOCAL or ip.startswith("10.0.2.") or ip.startswith("127."):
                if ph == "boot" and ip == "10.0.2.2" and port in (pport, aport):
                    direct.append({"phase": "boot", "proto": proto, "ip": ip, "port": port, "names": "(via proxy)"})
                continue
            nm = sorted(dns.get(ip, []))
            direct.append({"phase": ph, "proto": proto, "ip": ip, "port": port, "names": ",".join(nm)})
            for n in nm:
                hosts[n]["direct:" + ph] += 1
    host_rows = []
    for h, ph in hosts.items():
        host_rows.append({"app": app, "host": h, "regdomain": reg(h), "category": category(app, h),
                          **{p: ph.get(p, 0) for p in PHASES}, "direct": sum(v for k, v in ph.items() if k.startswith("direct")),
                          "phases": ",".join(sorted(ph))})
    # startup configuration fetches
    cfg = []
    for f in app_http:
        if f["phase"] != "startup":
            continue
        if CONFIG_RE.search(f.get("url", "")):
            body = f.get("resp_body") or ""
            keys = []
            try:
                j = json.loads(body)
                if isinstance(j, dict):
                    keys = list(j.get("entries", j).keys())[:60] if isinstance(j.get("entries", j), dict) else list(j.keys())[:60]
            except Exception:
                pass
            cfg.append({"host": f["host"], "url": f["url"][:300], "status": f.get("status"), "resp_len": f.get("resp_len"),
                        "category": category(app, f["host"]), "keys": keys, "resp_body": body})
    # leaks in outbound traffic
    leaks = []
    for f in app_http + [dict(x, behalf=True) for x in behalf]:
        blob = (f.get("url") or "") + "\n" + json.dumps(f.get("req_headers") or {}) + "\n" + (f.get("req_body") or "")
        for k in find_leaks(blob, idv):
            leaks.append({"app": app, "host": f["host"], "category": category(app, f["host"]), "identifier": k,
                          "phase": f["phase"], "via": "gms/system" if f.get("behalf") else "app",
                          "scheme": f.get("scheme"), "url": (f.get("url") or "")[:200]})
    cleartext = sorted({f["host"] for f in app_http if f.get("scheme") == "http"})
    # boot
    boot_lines = meta.get("boot_start_proc_lines") or []
    boot_proc = bool(meta.get("ps_after_reboot")) or bool(boot_lines)
    boot_hosts = sorted({r["host"] for r in host_rows if r["boot"] or "direct:boot" in r["phases"]})
    boot_net = bool(boot_hosts) or any(x["phase"] == "boot" for x in direct)
    # storage
    st = storage(app, d, pkg, idv)
    # logcat: lines with canary / identifiers from the app's PIDs
    pids = set(re.findall(r"Start proc (\d+):" + re.escape(pkg) + r"[/:]", "\n".join(boot_lines)))
    log_hits = Counter()
    for lf in ("logcat.txt", "logcat_boot.txt"):
        p = d / lf
        if not p.exists():
            continue
        txt = p.read_text(errors="replace")
        pids |= set(re.findall(r"Start proc (\d+):" + re.escape(pkg) + r"[/:]", txt))
        pids |= set(re.findall(r"^\S+ \S+\s+(\d+)\s+\d+ [VDIWEF] [^:]*: .*" + re.escape(pkg), txt, re.M))
        for line in txt.splitlines():
            f = line.split(None, 5)
            if len(f) < 6 or f[2] not in pids:
                continue
            for k in find_leaks(line, idv):
                log_hits[k] += 1
    st_hosts = static_hosts(app, pkg)
    st_regs = {reg(h) for h in st_hosts}
    dyn_regs = {r["regdomain"] for r in host_rows if r["category"] not in ("Local test server", "Platform (Google/OS)")}
    overlap = {
        "static_reg_domains": len(st_regs), "dynamic_reg_domains_nonplatform": len(dyn_regs),
        "dynamic_in_static": len(dyn_regs & st_regs), "dynamic_only": sorted(dyn_regs - st_regs),
        "static_contacted_frac": round(len(dyn_regs & st_regs) / len(st_regs), 3) if st_regs else None,
    }
    cats = Counter(r["category"] for r in host_rows if r["category"] != "Local test server")
    regs = {r["regdomain"] for r in host_rows if r["category"] != "Local test server"}
    summ = {
        "app": app, "pkg": pkg, "kind": kind, "exception": meta.get("exception"),
        "install_ok": "Success" in (meta.get("install") or ""), "launch": meta.get("launch_component"),
        "app_flows": len(app_http), "hosts": len([r for r in host_rows if r["category"] != "Local test server"]),
        "reg_domains": len(regs), "hosts_by_category": dict(cats),
        "startup_hosts": sorted({f["host"] for f in app_http if f["phase"] == "startup"}),
        "startup_config_fetches": [{k: v for k, v in c.items() if k != "resp_body"} for c in cfg],
        "tls_fail_hosts": tls_fail, "cleartext_hosts": cleartext,
        "leaks": sorted({(l["identifier"], l["category"], l["via"]) for l in leaks}),
        "leak_hosts": sorted({(l["identifier"], l["host"]) for l in leaks}),
        "behalf_flows": len(behalf), "behalf_hosts": sorted({f["host"] for f in behalf}),
        "direct_endpoints": direct[:50],
        "boot_process_started": boot_proc, "boot_start_lines": boot_lines[:5], "boot_network": boot_net,
        "boot_hosts": boot_hosts, "ps_after_reboot": meta.get("ps_after_reboot"),
        "sqlite_files": [s["path"] for s in st if s["unencrypted_sqlite"] and not s["path"].endswith(("-journal", "-wal", "-shm"))],
        "external_db_files": [s["path"] for s in st if s["external"]],
        "storage_hits": [(s["path"], s["hits"]) for s in st if s["hits"]],
        "logcat_hits": dict(log_hits), "playback_intent": (meta.get("playback_intent") or "")[-160:],
        "ids": ids, "static_vs_dynamic": overlap,
    }
    return summ, host_rows, cfg, leaks, st


def main():
    RES.mkdir(exist_ok=True)
    (RES / "config_payloads").mkdir(exist_ok=True)
    apps = sys.argv[1:] or sorted(p.name for p in RAW.iterdir()
                                  if (p / "meta.json").exists() and not p.name.endswith("_frida"))
    S, H, L, ST = [], [], [], []
    for a in apps:
        try:
            s, h, cfg, leaks, st = analyze(a)
        except Exception as e:
            print("FAILED", a, repr(e))
            continue
        S.append(s); H += h; L += leaks; ST += st
        json.dump(cfg, open(RES / "config_payloads" / f"{a}.json", "w"), indent=1)
        print(f"{a:16s} flows={s['app_flows']:4d} hosts={s['hosts']:3d} reg={s['reg_domains']:3d} cfg={len(cfg)} "
              f"leaks={len(s['leaks'])} boot_proc={s['boot_process_started']} boot_net={s['boot_network']} "
              f"sqlite={len(s['sqlite_files'])} ext={len(s['external_db_files'])} exc={s['exception']}")
    json.dump(S, open(RES / "summary.json", "w"), indent=1, default=str)
    for name, rows in (("hosts.csv", H), ("leaks.csv", L), ("storage.csv", ST)):
        if rows:
            with open(RES / name, "w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0]))
                w.writeheader(); w.writerows(rows)


if __name__ == "__main__":
    main()
