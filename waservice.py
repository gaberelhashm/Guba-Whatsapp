"""GUBA WhatsApp Guard background service.

The Java listener (WaListener) appends WhatsApp notification lines to wa_inbox.jsonl. This service takes those lines
every few seconds, classifies them on the phone, logs alerts and shows a notification for scam or spam. Every step is
wrapped so one failure never stops the service.
"""
import os
import time
import traceback

import core
import shieldcore as sc
import wacore as wc

POLL = 3
DATA = os.environ.get("PYTHON_SERVICE_ARGUMENT", "") or ""
if DATA:
    core.set_data_dir(DATA)


def main():
    sc.add_event("wainfo", "WhatsApp Guard started", "Listening for WhatsApp notifications")
    ctx = wc.new_context()
    fails = 0
    while True:
        if not wc.wa_settings()["on"]:
            break
        try:
            rows = wc.take_inbox()
            if rows:
                wc.process_entries(rows, ctx)
            fails = 0
        except Exception as e:  # keep the service alive
            fails += 1
            if fails in (1, 10):
                sc.add_event("error", "Guard step failed", type(e).__name__)
        time.sleep(POLL)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        try:
            sc.add_event("error", "WhatsApp Guard crashed", traceback.format_exc()[-200:])
        except Exception:
            pass
