#!/usr/bin/env python3
import collections
import json
import sys


def summarize(path):
    agg = collections.OrderedDict()
    with open(path, encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            if e.get("event_type") != "alert":
                continue
            a = e["alert"]
            k = (a["signature_id"], a["signature"])
            d = agg.setdefault(k, {"count": 0, "src": collections.Counter(), "dst": collections.Counter(),
                                   "first": e["timestamp"], "last": e["timestamp"],
                                   "category": a.get("category", ""), "severity": a.get("severity")})
            d["count"] += 1
            d["src"][e["src_ip"]] += 1
            d["dst"][f'{e["dest_ip"]}:{e.get("dest_port", "")}'] += 1
            d["first"] = min(d["first"], e["timestamp"])
            d["last"] = max(d["last"], e["timestamp"])
    return agg


def main():
    for path in sys.argv[1:] or ["out/eve.json"]:
        agg = summarize(path)
        total = sum(d["count"] for d in agg.values())
        print(f"== {path}: {total} alert(s), {len(agg)} signature(s)")
        for (sid, sig), d in sorted(agg.items(), key=lambda kv: -kv[1]["count"]):
            print(f"[{sid}] {sig}\n    count={d['count']} severity={d['severity']} category={d['category']}")
            print(f"    src ({len(d['src'])}): " + ", ".join(f"{k}×{v}" for k, v in d["src"].most_common()))
            print(f"    dst ({len(d['dst'])}): " + ", ".join(f"{k}×{v}" for k, v in d["dst"].most_common()))
            print(f"    time: {d['first'][11:23]} – {d['last'][11:23]} UTC")


if __name__ == "__main__":
    main()
