"""Structured JSON logging with rotation + optional SIEM shipping."""
import json
import logging
import os
import re
import sys
import time
import urllib.request
from logging.handlers import RotatingFileHandler, SysLogHandler
from queue import Queue
from threading import Thread

# RFC1918 + loopback + link-local scrubber (logging sanitization)
_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"127\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"169\.254\.\d{1,3}\.\d{1,3})\b")
_HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){2,}\b")

class JsonFormatter(logging.Formatter):
    def format(self, record):
        d = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for k in ("implant_id", "task_id", "event"):
            if hasattr(record, k):
                d[k] = getattr(record, k)
        if record.exc_info:
            d["exc"] = self.formatException(record.exc_info)
        return json.dumps(d, default=str)

class ScrubFilter(logging.Filter):
    """Redact RFC1918/loopback IPs and dotted hostnames from log lines."""

    def __init__(self, scrub=True):
        super().__init__()
        self.scrub = scrub

    def filter(self, record):
        if self.scrub:
            try:
                msg = record.getMessage()
                msg = _IP_RE.sub("[REDACTED_IP]", msg)
                msg = _HOST_RE.sub("[REDACTED_HOST]", msg)
                record.msg = msg
                record.args = ()
            except Exception:
                pass
        return True


def _attach(root, handler):
    root.addHandler(handler)

def setup(log_dir, level="INFO", siem_url=None, syslog_addr=None, scrub=True):
    os.makedirs(log_dir, exist_ok=True)
    root = logging.getLogger("alphax")
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.addFilter(ScrubFilter(scrub))

    fh = RotatingFileHandler(
        os.path.join(log_dir, "c2.log"),
        maxBytes=10 * 1024 * 1024, backupCount=5,
    )
    fh.setFormatter(JsonFormatter())
    _attach(root, fh)

    ch = logging.StreamHandler(sys.stderr)
    ch.setFormatter(JsonFormatter())
    _attach(root, ch)

    if syslog_addr:
        try:
            sh = SysLogHandler(address=syslog_addr)
            sh.setFormatter(JsonFormatter())
            _attach(root, sh)
        except Exception as e:
            root.warning("syslog unavailable: %s", e)

    if siem_url:
        q = Queue()

        def ship():
            while True:
                rec = q.get()
                if rec is None:
                    break
                try:
                    req = urllib.request.Request(
                        siem_url, data=json.dumps(rec).encode(),
                        headers={"Content-Type": "application/json"},
                    )
                    urllib.request.urlopen(req, timeout=5)
                except Exception:
                    pass

        Thread(target=ship, daemon=True).start()

        class Sink(logging.Handler):
            def emit(self, record):
                try:
                    q.put(json.loads(self.format(record)))
                except Exception:
                    pass

        sink = Sink()
        sink.setFormatter(JsonFormatter())
        _attach(root, sink)

    return root

def get_logger():
    return logging.getLogger("alphax")
