#!/usr/bin/env python3
"""Convert an Armadillo Zero spool file (<sid>.ndjson) to an asciicast v2 file.

    spool2cast.py SESSION.ndjson > session.cast
    asciinema play session.cast

Agent events and the session's end become markers ("m"). A summary goes to stderr.
"""
import base64
import codecs
import json
import sys
from datetime import datetime


def convert(lines):
    """Yield asciicast v2 lines (str) from spool envelope lines; return summary via StopIteration."""
    header = {"version": 2, "width": 80, "height": 24}
    events, summary = [], {"user": None, "src": None, "cmd": None, "uid": None, "end": None}
    decoder = codecs.getincrementaldecoder("utf-8")("replace")  # chunks can split UTF-8 characters
    t = 0.0
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        env = json.loads(raw)
        summary["uid"] = env.get("uid", summary["uid"])
        rec, agent = env.get("rec"), env.get("agent")
        if rec:
            t = rec.get("t", 0) / 1000.0
            kind = rec["type"]
            if kind == "start":
                header.update(width=rec["cols"], height=rec["rows"])
                try:
                    header["timestamp"] = int(datetime.fromisoformat(rec["wall"].replace("Z", "+00:00")).timestamp())
                except (KeyError, ValueError):
                    pass
                summary.update(user=rec.get("user"), src=rec.get("src"), cmd=rec.get("cmd"))
                header["title"] = f"{rec.get('user')}@{rec.get('src') or 'local'} {rec.get('wall', '')}"
            elif kind == "out":
                text = decoder.decode(base64.b64decode(rec["data"], validate=True))
                if text:
                    events.append([t, "o", text])
            elif kind == "resize":
                events.append([t, "r", f"{rec['cols']}x{rec['rows']}"])
            elif kind == "end":
                what = f"signal {rec['signal']}" if rec.get("signal") is not None else f"exit {rec.get('exit')}"
                summary["end"] = f"ended: {what}"
                events.append([t, "m", summary["end"]])
        elif agent:
            label = agent["type"] + (f": {agent['reason']}" if "reason" in agent else "") + (f" ({agent['detail']})" if "detail" in agent else "")
            if agent["type"] == "abnormal_end":
                summary["end"] = label
            events.append([t, "m", label])
    tail = decoder.decode(b"", final=True)
    if tail:
        events.append([t, "o", tail])
    out = [json.dumps(header)] + [json.dumps(e) for e in events]
    return out, summary


def self_test():
    b = lambda s: base64.b64encode(s).decode()
    euro = "€".encode()
    spool = [
        json.dumps({"sid": "x", "uid": 1001, "pid": 1, "recv": "r", "rec": {"v": 1, "type": "start", "seq": 0, "t": 0, "wall": "2026-12-08T00:00:00Z", "user": "clinic", "tty": True, "cmd": None, "src": "10.0.2.2:1", "cols": 100, "rows": 30}}),
        json.dumps({"sid": "x", "uid": 1001, "pid": 1, "recv": "r", "rec": {"v": 1, "type": "out", "seq": 1, "t": 500, "data": b(b"hi " + euro[:1])}}),
        json.dumps({"sid": "x", "uid": 1001, "pid": 1, "recv": "r", "rec": {"v": 1, "type": "out", "seq": 2, "t": 600, "data": b(euro[1:])}}),
        json.dumps({"sid": "x", "uid": 1001, "pid": 1, "recv": "r", "rec": {"v": 1, "type": "resize", "seq": 3, "t": 700, "cols": 80, "rows": 20}}),
        json.dumps({"sid": "x", "uid": 1001, "pid": 1, "recv": "r", "agent": {"type": "abnormal_end", "reason": "agent_restart"}}),
    ]
    out, s = convert(spool)
    head = json.loads(out[0])
    assert head["width"] == 100 and head["height"] == 30 and head["timestamp"] == 1796688000, head
    ev = [json.loads(l) for l in out[1:]]
    assert ev[0] == [0.5, "o", "hi "], ev  # split € held back, not mangled
    assert ev[1] == [0.6, "o", "€"], ev
    assert ev[2] == [0.7, "r", "80x20"], ev
    assert ev[3] == [0.7, "m", "abnormal_end: agent_restart"], ev
    assert s["user"] == "clinic" and s["end"] == "abnormal_end: agent_restart", s
    print("self-test OK")


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) != 2:
        sys.exit(__doc__.strip())
    with open(argv[1], encoding="utf-8") as f:
        out, s = convert(f)
    sys.stdout.write("\n".join(out) + "\n")
    who = s["user"] or f"uid {s['uid']} (no start record)"
    print(f"{who} from {s['src'] or 'local'} — cmd: {s['cmd'] or 'interactive'} — {s['end'] or 'no end record'}", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
