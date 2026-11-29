#!/usr/bin/env python3
"""Dynamic analysis harness (Android 11 / API 30 x86_64 emulator, ARM translation).

Every app starts from the same clean snapshot ("clean": rooted, mitmproxy CA in
the system store, global HTTP proxy -> host mitmproxy, canary GPS fix, no
accounts, no IPTV service configured).

Phases (the current phase is written to a file the mitmproxy addon reads):
  install     adb install -g (all requested runtime permissions granted)
  startup     launcher/leanback activity started, no interaction, STARTUP_S
  explore     UI exerciser (monkey, fixed seed, restricted to the package)
  playback    VIEW intent for a LOCAL test stream (HLS for players, M3U for
              IPTV clients); no third-party IPTV service is ever configured
  background  HOME pressed, app left in background, BACKGROUND_S
  boot        device rebooted WITHOUT launching the app; POSTBOOT_S observed

Captured per app (dynamic_analysis/raw/<app>/):
  flows.jsonl    every proxied HTTP(S) flow (+TLS failures), tagged by phase
  net.pcap       full capture at the emulator NIC (DNS, SNI, non-proxied traffic)
  logcat*.txt    full logcat (pre- and post-reboot)
  data.tgz       /data/data/<pkg> after the background phase
  files.txt      ls -lZR of the app's private and external storage
  ids.json       per-app SSAID (ANDROID_ID), advertising ID, canary location
  meta.json      phase timestamps, launch component, boot-start evidence
  frida.log      (optional, --frida) runtime hook output

usage: run_dynamic.py <app> <pkg> <apk|dir-of-splits|.apkm> <iptv|player|baseline> [--frida hooks.js]
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

HOME = Path.home()
ADB = str(HOME / "android-sdk/platform-tools/adb")
MITM = str(HOME / "tools/venv/bin/mitmdump")
FRIDA = str(HOME / "tools/venv/bin/frida")
HERE = Path(__file__).resolve().parent
OUT = HERE / "raw"
SERIAL = os.environ.get("ANDROID_SERIAL", "emulator-5554")
PROXY_PORT = int(os.environ.get("DYN_PROXY_PORT", "8080"))
STARTUP_S, EXPLORE_S, PLAYBACK_S, BACKGROUND_S, POSTBOOT_S = 75, 90, 45, 60, 75
APP_PORT = PROXY_PORT + 1   # the target app UID is DNAT-ed to this mitmproxy listener
CONSOLE_OUT = HOME / ".android/avd/iptv30.avd/console_out"
CA = "c8750f0d.0"
GEO = ("65.4321", "12.3456")  # lon, lat canary (emulator 'geo fix' takes lon lat)
HLS = "http://10.0.2.2:8000/hls/index.m3u8"
M3U = "http://10.0.2.2:8000/test.m3u"


def adb(*a, timeout=180):
    try:
        r = subprocess.run([ADB, "-s", SERIAL, *a], capture_output=True, text=True,
                           timeout=timeout, errors="replace")
        return (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def sh(cmd, timeout=180):
    return adb("shell", cmd, timeout=timeout)


def wait_boot(limit=300):
    adb("wait-for-device", timeout=limit)
    t0 = time.time()
    while time.time() - t0 < limit:
        if sh("getprop sys.boot_completed", timeout=20).strip() == "1":
            return True
        time.sleep(2)
    return False


def install_ca():
    """Re-overlay the system CA store with a tmpfs that includes the mitmproxy CA."""
    sh(f"[ -f /system/etc/security/cacerts/{CA} ] || (mkdir -p /data/local/tmp/cacerts && "
       "cp /system/etc/security/cacerts/* /data/local/tmp/cacerts/ && "
       "mount -t tmpfs tmpfs /system/etc/security/cacerts && "
       "cp /data/local/tmp/cacerts/* /system/etc/security/cacerts/ && "
       f"cp /data/local/tmp/{CA} /system/etc/security/cacerts/ && "
       "chmod 644 /system/etc/security/cacerts/* && "
       "chcon u:object_r:system_file:s0 /system/etc/security/cacerts/*)")


def split_files(src):
    """Return the list of APK files to install for src (apk, dir of splits, .apkm/.xapk)."""
    p = Path(src)
    if p.is_dir():
        return sorted(str(x) for x in p.glob("*.apk"))
    if p.suffix in (".apkm", ".xapk"):
        d = Path(tempfile.mkdtemp(prefix="splits_"))
        with zipfile.ZipFile(p) as z:
            for n in z.namelist():
                if n.endswith(".apk") and "/" not in n:
                    z.extract(n, d)
        return sorted(str(x) for x in d.glob("*.apk"))
    return [str(p)]


def install(src):
    files = split_files(src)
    if len(files) == 1:
        return adb("install", "-r", "-g", files[0], timeout=600)
    out = adb("install-multiple", "-r", "-g", *files, timeout=600)
    if "Success" not in out:  # drop splits for other ABIs/densities and retry
        keep = [f for f in files if not re.search(r"config\.(armeabi|mips|x86\b|[a-z]{2}\.apk|.*dpi)", Path(f).name)]
        out += "\nRETRY:\n" + adb("install-multiple", "-r", "-g", *keep, timeout=600)
    return out


def launch_component(pkg):
    for cat in ("android.intent.category.LAUNCHER", "android.intent.category.LEANBACK_LAUNCHER"):
        o = sh(f"cmd package resolve-activity --brief -a android.intent.action.MAIN -c {cat} {pkg}")
        last = o.strip().splitlines()[-1] if o.strip() else ""
        if "/" in last and "No activity" not in o:
            return last.strip(), cat
    return None, None


def attribute_uid(uid, d, meta, suffix=""):
    """Route the app UID's proxied TCP to APP_PORT and poll its sockets in /proc/net."""
    if not uid:
        return
    rule = (f"OUTPUT -p tcp -d 10.0.2.2 --dport {PROXY_PORT} -m owner --uid-owner {uid} "
            f"-j DNAT --to-destination 10.0.2.2:{APP_PORT}")
    sh(f"iptables -t nat -C {rule} 2>/dev/null || iptables -t nat -I {rule}")
    meta["iptables" + suffix] = sh("iptables -t nat -S OUTPUT").strip()
    adb("push", str(HERE / "netpoll.sh"), "/data/local/tmp/netpoll.sh")
    sh("chmod 755 /data/local/tmp/netpoll.sh")
    sh(f"nohup /data/local/tmp/netpoll.sh {uid} /data/local/tmp/netpoll_{uid}{suffix}.txt >/dev/null 2>&1 &", timeout=10)


class Phase:
    def __init__(self, path, meta):
        self.path, self.meta = path, meta

    def __call__(self, name):
        Path(self.path).write_text(name)
        self.meta.setdefault("phases", {})[name] = time.time()
        print(f"[{time.strftime('%H:%M:%S')}] phase {name}", flush=True)


def main():
    app, pkg, src, kind = sys.argv[1:5]
    frida_js = sys.argv[sys.argv.index("--frida") + 1] if "--frida" in sys.argv else None
    d = OUT / (app + ("_frida" if frida_js else ""))
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    meta = {"app": app, "pkg": pkg, "src": str(src), "kind": kind, "serial": SERIAL,
            "frida": frida_js, "started": time.time(),
            "durations": dict(startup=STARTUP_S, explore=EXPLORE_S,
                              playback=PLAYBACK_S, background=BACKGROUND_S, postboot=POSTBOOT_S)}
    phase = Phase(d / "phase.txt", meta)
    phase("reset")

    # 1. clean snapshot, root, proxy, canary location
    meta["snapshot_load"] = adb("emu", "avd", "snapshot", "load", "clean").strip()
    wait_boot()
    adb("root"); time.sleep(2); wait_boot()
    install_ca()
    sh(f"settings put global http_proxy 10.0.2.2:{PROXY_PORT}")
    adb("emu", "geo", "fix", *GEO)
    meta["ca_present"] = CA in sh(f"ls /system/etc/security/cacerts/{CA}")
    meta["proxy"] = sh("settings get global http_proxy").strip()
    try:
        meta["guest_minus_host_s"] = int(sh("date +%s").strip()) - time.time()
    except ValueError:
        pass
    sh("logcat -c")

    env = dict(os.environ, DYN_PHASE_FILE=str(d / "phase.txt"))
    mitm = subprocess.Popen(
        [MITM, "-q", "--mode", f"regular@{PROXY_PORT}", "--mode", f"regular@{APP_PORT}",
         "-s", str(HERE / "mitm_logger.py"),
         "--set", f"flowlog={d / 'flows.jsonl'}", "--ssl-insecure",
         "--set", "map_remote=|//10\\.0\\.2\\.2:8000/|//127.0.0.1:8000/",
         "--set", "connection_strategy=lazy"],
        stdout=open(d / "mitm.log", "w"), stderr=subprocess.STDOUT, env=env)
    pcap_name = f"{app}{'_frida' if frida_js else ''}.pcap"
    adb("emu", "network", "capture", "start", pcap_name)
    logcat = subprocess.Popen([ADB, "-s", SERIAL, "logcat", "-v", "threadtime", "-b", "all"],
                              stdout=open(d / "logcat.txt", "w"), stderr=subprocess.DEVNULL)
    time.sleep(3)
    frida = None
    try:
        # 2. install
        phase("install")
        meta["install"] = install(src)[-600:]
        if "Success" not in meta["install"]:
            raise RuntimeError("install failed: " + meta["install"])
        meta["dumpsys_package"] = sh(f"dumpsys package {pkg}")[:200000]
        uidm = re.search(r"uid:(\d+)", sh(f"pm list packages -U {pkg}")) or \
            re.search(r"userId=(\d+)", meta["dumpsys_package"])
        uid = uidm.group(1) if uidm else None
        meta["uid"] = uid
        attribute_uid(uid, d, meta)

        # 3. startup (no interaction)
        comp, cat = launch_component(pkg)
        meta["launch_component"], meta["launch_category"] = comp, cat
        sh("input keyevent KEYCODE_WAKEUP"); sh("wm dismiss-keyguard")
        phase("startup")
        if frida_js:
            sh("pidof frida-server >/dev/null || (nohup /data/local/tmp/frida-server >/dev/null 2>&1 &)", timeout=15)
            time.sleep(3)
            meta["frida_server_pid"] = sh("pidof frida-server").strip()
            frida = subprocess.Popen(
                [FRIDA, "-D", SERIAL, "-f", pkg, "-l", frida_js, "-q", "-t", "100000",
                 "-o", str(d / "frida.log")],
                stdout=open(d / "frida.stdout", "w"), stderr=subprocess.STDOUT)
            time.sleep(8)
            if comp:  # bring the launcher activity up in the spawned process
                sh(f"am start -n {comp}")
        elif comp:
            meta["launch"] = sh(f"am start -W -n {comp}")[-400:]
        else:
            meta["launch"] = sh(f"monkey -p {pkg} 1")[-400:]
        time.sleep(STARTUP_S)
        sh(f"screencap -p /data/local/tmp/s1.png"); adb("pull", "/data/local/tmp/s1.png", str(d / "startup.png"))

        # 4. UI exploration
        phase("explore")
        meta["monkey"] = sh(
            f"timeout {EXPLORE_S} monkey -p {pkg} -s 4242 --throttle 250 --pct-syskeys 0 --pct-appswitch 0 "
            f"--ignore-crashes --ignore-timeouts --ignore-security-exceptions 100000", timeout=EXPLORE_S + 60)[-300:]
        sh("pkill -f com.android.commands.monkey")
        sh(f"screencap -p /data/local/tmp/s2.png"); adb("pull", "/data/local/tmp/s2.png", str(d / "explore.png"))

        # 5. playback of a local test stream
        phase("playback")
        if kind in ("iptv", "player"):
            uri, mime = (M3U, "audio/x-mpegurl") if kind == "iptv" else (HLS, "application/vnd.apple.mpegurl")
            meta["playback_intent"] = sh(f"am start -a android.intent.action.VIEW -d {uri} -t {mime} -p {pkg}")[-400:]
            if "Error" in meta["playback_intent"] or "unable" in meta["playback_intent"].lower():
                meta["playback_intent"] += "\nFALLBACK:" + sh(
                    f"am start -a android.intent.action.VIEW -d {uri} -p {pkg}")[-300:]
            time.sleep(PLAYBACK_S)
            sh(f"screencap -p /data/local/tmp/s3.png"); adb("pull", "/data/local/tmp/s3.png", str(d / "playback.png"))

        # 6. background
        phase("background")
        sh("input keyevent KEYCODE_HOME")
        time.sleep(BACKGROUND_S)

        # 7. collect storage + identifiers (before reboot)
        phase("collect")
        meta["ps_before_reboot"] = sh(f"ps -A -o PID,USER,NAME | grep -F {pkg}").strip()
        sh(f"tar -C /data/data -czf /data/local/tmp/app.tgz {pkg} 2>/dev/null; "
           f"tar -czf /data/local/tmp/ext.tgz /sdcard/Android/data/{pkg} /sdcard/Android/media/{pkg} 2>/dev/null")
        adb("pull", "/data/local/tmp/app.tgz", str(d / "data.tgz"))
        adb("pull", "/data/local/tmp/ext.tgz", str(d / "ext.tgz"))
        (d / "files.txt").write_text(sh(
            f"ls -lZR /data/data/{pkg} /data/user_de/0/{pkg} /sdcard/Android/data/{pkg} 2>&1", timeout=120))
        (d / "sdcard_new.txt").write_text(sh("find /sdcard -newer /data/local/tmp/" + CA + " -type f 2>/dev/null | head -500"))
        ids = {"canary_lat": GEO[1], "canary_lon": GEO[0], "uid": uid}
        ssaid = sh("cat /data/system/users/0/settings_ssaid.xml")
        m = re.search(r'value="([0-9a-f]{16})"[^>]*package="%s"' % re.escape(pkg), ssaid) or \
            re.search(r'package="%s"[^>]*value="([0-9a-f]{16})"' % re.escape(pkg), ssaid)
        ids["ssaid"] = m.group(1) if m else None
        adid = sh("cat /data/data/com.google.android.gms/shared_prefs/adid_settings.xml")
        m = re.search(r'name="adid_key">([0-9a-f-]{36})<', adid)
        ids["aaid"] = m.group(1) if m else None
        ids["serial"] = sh("getprop ro.serialno").strip()
        ids["build_fingerprint"] = sh("getprop ro.build.fingerprint").strip()
        (d / "ids.json").write_text(json.dumps(ids, indent=1))

        # 8. reboot without launching the app
        if frida:
            frida.terminate()
        logcat.terminate()
        phase("boot")
        adb("reboot", timeout=60)
        time.sleep(5)
        meta["reboot_ok"] = wait_boot(300)
        meta["boot_completed_at"] = time.time()
        adb("root"); time.sleep(2); wait_boot(60)
        attribute_uid(uid, d, meta, suffix="_boot")
        install_ca()
        logcat = subprocess.Popen([ADB, "-s", SERIAL, "logcat", "-v", "threadtime", "-b", "all", "-d"],
                                  stdout=open(d / "logcat_boot_early.txt", "w"), stderr=subprocess.DEVNULL)
        time.sleep(POSTBOOT_S)
        logcat.wait(timeout=60)
        meta["ps_after_reboot"] = sh(f"ps -A -o PID,USER,STIME,NAME | grep -F {pkg}").strip()
        subprocess.run([ADB, "-s", SERIAL, "logcat", "-v", "threadtime", "-b", "all", "-d"],
                       stdout=open(d / "logcat_boot.txt", "w"), stderr=subprocess.DEVNULL, timeout=120)
        boot_lines = [l for l in open(d / "logcat_boot.txt", errors="replace")
                      if pkg in l and ("Start proc" in l or "for broadcast" in l or "startProcess" in l)]
        meta["boot_start_proc_lines"] = boot_lines[:20]
    except Exception as e:  # keep partial results
        meta["exception"] = repr(e)
        print("EXCEPTION", e, flush=True)
    finally:
        phase("done")
        for p in (frida, logcat):
            if p and p.poll() is None:
                p.terminate()
        adb("emu", "network", "capture", "stop")
        time.sleep(2)
        try:
            shutil.move(str(CONSOLE_OUT / pcap_name), str(d / "net.pcap"))
        except OSError as e:
            meta["pcap_error"] = repr(e)
        sh("pkill -f netpoll.sh; true")
        adb("pull", f"/data/local/tmp/netpoll_{meta.get('uid')}.txt", str(d / "netpoll.txt"))
        adb("pull", f"/data/local/tmp/netpoll_{meta.get('uid')}_boot.txt", str(d / "netpoll_boot.txt"))
        mitm.terminate()
        try:
            mitm.wait(timeout=20)
        except subprocess.TimeoutExpired:
            mitm.kill()
        meta["finished"] = time.time()
        (d / "meta.json").write_text(json.dumps(meta, indent=1, default=str))
        print("DONE", app, meta.get("exception", "ok"), flush=True)


if __name__ == "__main__":
    main()
