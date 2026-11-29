"""mitmproxy addon: one JSON line per HTTP(S) flow, plus TLS/connection failures.

Every record is tagged with the harness phase read from $DYN_PHASE_FILE at the
time the request was seen (install/startup/explore/playback/background/boot).
Request bodies are kept (decoded, truncated) so identifier and location leaks
can be searched offline; response bodies are kept only for configuration-like
responses (JSON/XML/protobuf text) up to RESP_MAX bytes.

usage: mitmdump -s mitm_logger.py --set flowlog=<out.jsonl>
"""
import json
import os
import time

from mitmproxy import ctx

REQ_MAX = 64 * 1024
RESP_MAX = 256 * 1024
TEXTY = ("json", "xml", "text", "javascript", "x-www-form-urlencoded", "protobuf")


def _phase():
    try:
        with open(os.environ.get("DYN_PHASE_FILE", "/nonexistent")) as f:
            return f.read().strip()
    except OSError:
        return "?"


def _text(msg, limit):
    try:
        b = msg.get_content(strict=False) or b""
    except Exception:
        b = msg.raw_content or b""
    return b[:limit].decode("utf-8", "backslashreplace"), len(b)


def _lport(conn):
    try:
        return conn.sockname[1]
    except Exception:
        return None


class FlowLog:
    def load(self, loader):
        loader.add_option("flowlog", str, "flows.jsonl", "output JSONL path")

    def _w(self, rec):
        rec.setdefault("ts", time.time())
        rec.setdefault("phase", _phase())
        with open(ctx.options.flowlog, "a") as f:
            f.write(json.dumps(rec) + "\n")

    def response(self, flow):
        self._flow(flow, None)

    def error(self, flow):
        self._flow(flow, str(flow.error))

    def _flow(self, flow, err):
        rq, rs = flow.request, flow.response
        body, blen = _text(rq, REQ_MAX)
        rec = {
            "kind": "http", "ts": rq.timestamp_start, "method": rq.method,
            "scheme": rq.scheme, "host": rq.pretty_host, "port": rq.port,
            "url": rq.pretty_url[:4096], "req_headers": dict(rq.headers),
            "req_body": body, "req_len": blen, "error": err,
            "sni": getattr(flow.client_conn, "sni", None),
            "lport": _lport(flow.client_conn),
        }
        if rs is not None:
            ct = rs.headers.get("content-type", "")
            rec.update(status=rs.status_code, resp_ct=ct,
                       resp_len=len(rs.raw_content or b""))
            if any(t in ct.lower() for t in TEXTY):
                rec["resp_body"], _ = _text(rs, RESP_MAX)
        self._w(rec)

    def tls_failed_client(self, data):
        self._w({"kind": "tls_failed_client", "sni": data.conn.sni,
                 "lport": _lport(data.conn), "error": str(data.conn.error)})

    def tls_failed_server(self, data):
        self._w({"kind": "tls_failed_server", "sni": data.conn.sni,
                 "addr": str(data.conn.address), "error": str(data.conn.error)})

    def http_connect(self, flow):
        self._w({"kind": "connect", "host": flow.request.pretty_host,
                 "port": flow.request.port, "lport": _lport(flow.client_conn),
                 "ts": flow.request.timestamp_start})


addons = [FlowLog()]
