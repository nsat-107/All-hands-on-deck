// Runtime verification of privacy source -> sink paths (Frida, Java bridge).
//
// Sources hooked (caller stack recorded, returned value added to a watch-list):
//   location : LocationManager.getLastKnownLocation / requestLocationUpdates /
//              Location.getLatitude|getLongitude
//   device_id: Settings.Secure.getString(..,"android_id"), AdvertisingIdClient$Info.getId,
//              TelephonyManager.getDeviceId|getImei|getSubscriberId, Build.getSerial
// Sinks hooked (event emitted only when the argument contains a watched value
// or the canary coordinates):
//   log      : android.util.Log.{v,d,i,w,e,wtf,println}
//   database : SQLiteDatabase.insertWithOnConflict / updateWithOnConflict / execSQL
//   prefs    : SharedPreferencesImpl$EditorImpl.putString / putFloat / putLong
// Each event is printed as one line:  EVT {json}
'use strict';

const CANARY = ['12.345', '65.432', '12,345', '65,432'];
const watch = new Set(['4639a100-76a3-4c2f-9374-74ecd5706509']);  // device AAID (fixed in the clean image) + runtime values seen at sources
const seen = new Set();           // dedupe key: kind|api|top frames

function frames() {
  const st = Java.use('android.util.Log').getStackTraceString(Java.use('java.lang.Exception').$new());
  return st.split('\n').slice(1).map(s => s.trim().replace(/^at /, ''))
    .filter(s => s && !s.startsWith('java.lang.reflect') && !s.startsWith('android.util.Log.getStackTraceString'))
    .slice(0, 14);
}

function owner(fr) {
  // first frame that is not framework / java / kotlin runtime
  for (const f of fr) {
    if (!/^(android\.|java\.|javax\.|kotlin\.|kotlinx\.|com\.android\.|dalvik\.|libcore\.|sun\.|org\.json\.)/.test(f)) {
      return f;
    }
  }
  return fr[0] || '?';
}

function emit(kind, api, extra) {
  const fr = frames();
  const key = kind + '|' + api + '|' + fr.slice(0, 6).join('|');
  if (seen.has(key)) return;
  seen.add(key);
  const rec = Object.assign({ kind: kind, api: api, owner: owner(fr), stack: fr, t: Date.now() }, extra || {});
  console.log('EVT ' + JSON.stringify(rec));
}

function matches(s) {
  if (s === null || s === undefined) return null;
  s = '' + s;
  for (const c of CANARY) if (s.indexOf(c) >= 0) return 'location:' + c;
  for (const w of watch) if (w.length >= 8 && s.indexOf(w) >= 0) return 'id:' + w;
  return null;
}

function hookAll(clsName, method, cb) {
  try {
    const C = Java.use(clsName);
    C[method].overloads.forEach(ov => {
      ov.implementation = function () {
        const ret = ov.apply(this, arguments);
        try { cb.call(this, arguments, ret, ov); } catch (e) { /* never break the app */ }
        return ret;
      };
    });
    console.log('HOOKED ' + clsName + '.' + method + ' x' + C[method].overloads.length);
  } catch (e) {
    console.log('NOHOOK ' + clsName + '.' + method + ' ' + e);
  }
}

Java.perform(function () {
  // ---------------- sources ----------------
  hookAll('android.location.LocationManager', 'getLastKnownLocation', function (a, ret) {
    emit('source', 'LocationManager.getLastKnownLocation', { provider: '' + a[0], has_fix: ret !== null });
  });
  hookAll('android.location.LocationManager', 'requestLocationUpdates', function (a) {
    emit('source', 'LocationManager.requestLocationUpdates', { provider: '' + a[0] });
  });
  hookAll('android.location.Location', 'getLatitude', function (a, ret) {
    emit('source', 'Location.getLatitude', { value: '' + ret });
  });
  hookAll('android.location.Location', 'getLongitude', function (a, ret) {
    emit('source', 'Location.getLongitude', { value: '' + ret });
  });
  hookAll('android.provider.Settings$Secure', 'getString', function (a, ret) {
    if (('' + a[1]) === 'android_id') {
      if (ret) watch.add('' + ret);
      emit('source', 'Settings.Secure.getString(android_id)', { value: '' + ret });
    }
  });
  hookAll('com.google.android.gms.ads.identifier.AdvertisingIdClient$Info', 'getId', function (a, ret) {
    if (ret) watch.add('' + ret);
    emit('source', 'AdvertisingIdClient$Info.getId', { value: '' + ret });
  });
  ['getDeviceId', 'getImei', 'getSubscriberId', 'getLine1Number', 'getSimSerialNumber'].forEach(m =>
    hookAll('android.telephony.TelephonyManager', m, function (a, ret) {
      if (ret) watch.add('' + ret);
      emit('source', 'TelephonyManager.' + m, { value: '' + ret });
    }));
  hookAll('android.os.Build', 'getSerial', function (a, ret) {
    if (ret) watch.add('' + ret);
    emit('source', 'Build.getSerial', { value: '' + ret });
  });

  // ---------------- sinks ----------------
  ['v', 'd', 'i', 'w', 'e', 'wtf', 'println'].forEach(m =>
    hookAll('android.util.Log', m, function (a) {
      const msg = a.length >= 3 && m === 'println' ? a[2] : a[1];
      const hit = matches(msg);
      if (hit) emit('sink', 'Log.' + m, { tag: '' + (m === 'println' ? a[1] : a[0]), match: hit, msg: ('' + msg).slice(0, 300) });
    }));
  ['insertWithOnConflict', 'updateWithOnConflict'].forEach(m =>
    hookAll('android.database.sqlite.SQLiteDatabase', m, function (a) {
      const hit = matches(a[0]) || matches(a[2]);
      if (hit) emit('sink', 'SQLiteDatabase.' + m, { db: '' + this.getPath(), table: '' + a[0], match: hit, values: ('' + a[2]).slice(0, 300) });
    }));
  hookAll('android.database.sqlite.SQLiteDatabase', 'execSQL', function (a) {
    let s = '' + a[0];
    if (a.length > 1 && a[1]) { try { s += ' ' + Java.use('java.util.Arrays').toString(a[1]); } catch (e) {} }
    const hit = matches(s);
    if (hit) emit('sink', 'SQLiteDatabase.execSQL', { db: '' + this.getPath(), match: hit, sql: s.slice(0, 300) });
  });
  ['putString', 'putFloat', 'putLong'].forEach(m =>
    hookAll('android.app.SharedPreferencesImpl$EditorImpl', m, function (a) {
      const hit = matches(a[1]);
      if (hit) emit('sink', 'SharedPreferences.' + m, { key: '' + a[0], match: hit, value: ('' + a[1]).slice(0, 200) });
    }));
  console.log('HOOKS_READY');
});
