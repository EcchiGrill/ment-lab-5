#!/usr/bin/env python3
import argparse
import collections
import datetime as dt
import ipaddress
import json
import statistics
import subprocess
import sys

FIELDS = [
    "frame.time_epoch", "eth.src", "eth.dst",
    "arp.opcode", "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
    "ip.src", "ip.dst", "ip.ttl",
    "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack",
    "tcp.flags.reset", "tcp.window_size_value", "tcp.options.mss_val",
    "tcp.analysis.retransmission",
    "icmp.type", "udp.dstport", "dns.flags.response",
    "http.request", "http.response.code", "http.time", "http.request.uri",
]


def utc(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def load(pcap):
    cmd = ["tshark", "-r", pcap, "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        v = line.split("\t")
        v += [""] * (len(FIELDS) - len(v))
        r = dict(zip(FIELDS, v))
        r["t"] = float(r["frame.time_epoch"])
        rows.append(r)
    return rows


def is_true(x):
    return x in ("1", "True", "true")


def maxwin(ts, w):
    """Максимальна кількість подій у ковзному вікні w секунд."""
    ts = sorted(ts)
    j = best = 0
    for i in range(len(ts)):
        while ts[i] - ts[j] > w:
            j += 1
        best = max(best, i - j + 1)
    return best


def per_second_peak(ts, t0):
    """Пік за 1-секундні інтервали, вирівняні на початок дампу (як tshark io,stat,1)."""
    c = collections.Counter(int(t - t0) for t in ts)
    sec, n = c.most_common(1)[0]
    return n, t0 + sec


def rt_stats(vals):
    if not vals:
        return None
    v = sorted(x * 1000 for x in vals)
    return {"n": len(v), "median_ms": round(statistics.median(v), 1),
            "mean_ms": round(statistics.mean(v), 1),
            "p95_ms": round(v[max(0, int(0.95 * len(v)) - 1)], 1),
            "max_ms": round(v[-1], 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("-o", "--output", default="-")
    a = ap.parse_args()

    rows = load(a.pcap)
    t0, t1 = rows[0]["t"], rows[-1]["t"]
    res = {"pcap": a.pcap, "packets": len(rows),
           "first_packet_utc": utc(t0), "last_packet_utc": utc(t1),
           "duration_s": round(t1 - t0, 3)}

    arp_req = [r for r in rows if r["arp.opcode"] == "1"]
    arp_rep = [r for r in rows if r["arp.opcode"] == "2"]
    ip_mac = {r["arp.src.proto_ipv4"]: r["eth.src"] for r in arp_rep}
    internal = {r["arp.src.proto_ipv4"] for r in arp_req} | set(ip_mac)
    net = ipaddress.ip_network(sorted(internal)[0] + "/24", strict=False)
    inside = lambda ip: bool(ip) and ipaddress.ip_address(ip) in net

    ext_mac = collections.Counter(r["eth.dst"] for r in rows if r["ip.dst"] and not inside(r["ip.dst"]))
    gw_mac = ext_mac.most_common(1)[0][0]
    gw_ip = next((ip for ip, m in ip_mac.items() if m == gw_mac), None)
    dns_srv = collections.Counter(r["ip.src"] for r in rows
                                  if is_true(r["dns.flags.response"]) and inside(r["ip.src"]) and inside(r["ip.dst"]))
    dns_ip = dns_srv.most_common(1)[0][0] if dns_srv else None
    dns_upstream = sorted({r["ip.dst"] for r in rows if r["ip.src"] == dns_ip and r["udp.dstport"] == "53"
                           and not inside(r["ip.dst"])})
    web = collections.Counter(r["ip.src"] for r in rows if is_true(r["tcp.flags.syn"]) and is_true(r["tcp.flags.ack"])
                              and r["tcp.srcport"] == "80" and inside(r["ip.src"]))
    web_ip = web.most_common(1)[0][0]
    res["network"] = {"subnet": str(net), "gateway": {"ip": gw_ip, "mac": gw_mac},
                      "dns_server": {"ip": dns_ip, "forwards_to": dns_upstream},
                      "web_server": {"ip": web_ip, "port": 80, "mac": ip_mac.get(web_ip)}}

    by_sender = collections.defaultdict(set)
    for r in arp_req:
        by_sender[r["arp.src.proto_ipv4"]].add(r["arp.dst.proto_ipv4"])
    recon_src = max(by_sender, key=lambda s: len(by_sender[s]))
    rr = [r for r in arp_req if r["arp.src.proto_ipv4"] == recon_src]
    replied = sorted({r["arp.src.proto_ipv4"] for r in arp_rep if r["arp.dst.proto_ipv4"] == recon_src},
                     key=ipaddress.ip_address)
    echo = [r for r in rows if r["ip.src"] == recon_src and r["icmp.type"] == "8"]
    echo_rep = sorted({r["ip.src"] for r in rows if r["ip.dst"] == recon_src and r["icmp.type"] == "0"},
                      key=ipaddress.ip_address)
    rt = [r["t"] for r in rr] + [r["t"] for r in rows if r["ip.dst"] == recon_src and r["icmp.type"] == "0"]
    res["recon"] = {
        "type": "ARP sweep + ICMP echo of discovered hosts" if echo else "ARP sweep only",
        "source": recon_src, "source_mac": rr[0]["eth.src"],
        "start_utc": utc(min(r["t"] for r in rr)), "end_utc": utc(max(rt)),
        "arp_requests": len(rr), "addresses_probed": len(by_sender[recon_src]),
        "arp_replied": replied, "icmp_echo_sent_to": len({r["ip.dst"] for r in echo}),
        "icmp_echo_replied": echo_rep,
    }

    syn = [r for r in rows if is_true(r["tcp.flags.syn"]) and not is_true(r["tcp.flags.ack"])]
    pair_ports = collections.defaultdict(set)
    for r in syn:
        pair_ports[(r["ip.src"], r["ip.dst"])].add(int(r["tcp.dstport"]))
    sc_src, sc_dst = max(pair_ports, key=lambda k: len(pair_ports[k]))
    pair = [r for r in rows if r["tcp.srcport"] and {r["ip.src"], r["ip.dst"]} == {sc_src, sc_dst}]
    opened = sorted({int(r["tcp.srcport"]) for r in pair if r["ip.src"] == sc_dst
                     and is_true(r["tcp.flags.syn"]) and is_true(r["tcp.flags.ack"])})
    closed = {int(r["tcp.srcport"]) for r in pair if r["ip.src"] == sc_dst and is_true(r["tcp.flags.reset"])}
    after = collections.Counter()
    for p in opened:
        seq = [r for r in pair if r["ip.src"] == sc_src and r["tcp.dstport"] == str(p)
               and not is_true(r["tcp.flags.syn"])]
        if seq:
            first = seq[0]
            after["ACK" if is_true(first["tcp.flags.ack"]) and not is_true(first["tcp.flags.reset"]) else "RST"] += 1
    sc_syn = [r for r in syn if r["ip.src"] == sc_src and r["ip.dst"] == sc_dst]
    win = collections.Counter(r["tcp.window_size_value"] for r in sc_syn)
    scan_type = "TCP connect scan (full handshake, then RST/ACK)" if after.get("ACK") else "TCP SYN scan (half-open)"
    ports = sorted(pair_ports[(sc_src, sc_dst)])
    res["port_scan"] = {
        "source": sc_src, "target": sc_dst, "type": scan_type,
        "start_utc": utc(pair[0]["t"]), "end_utc": utc(pair[-1]["t"]),
        "duration_s": round(pair[-1]["t"] - pair[0]["t"], 3),
        "ports_probed": len(ports), "port_range": f"{ports[0]}-{max(p for p in ports if p <= 1024)}"
        + (" + " + ",".join(map(str, [p for p in ports if p > 1024])) if ports[-1] > 1024 else ""),
        "open_ports": opened, "closed_ports_count": len(closed - set(opened)),
        "unanswered_ports": len(set(ports) - set(opened) - closed),
        "syn_window_sizes": dict(win), "syn_mss": dict(collections.Counter(r["tcp.options.mss_val"] for r in sc_syn)),
        "unique_src_ports": len({r["tcp.srcport"] for r in sc_syn}),
        "after_synack": dict(after), "peak_syn_per_s": maxwin([r["t"] for r in sc_syn], 1),
    }

    excl = {sc_src}
    units = {
        "HTTP flood": [r for r in rows if r["http.request"] and r["ip.src"] not in excl],
        "SYN flood": [r for r in syn if r["ip.src"] not in excl],
        "UDP flood": [r for r in rows if r["udp.dstport"] and r["ip.src"] not in excl],
    }
    best = None
    for kind, lst in units.items():
        if not lst:
            continue
        by_dst = collections.Counter(r["ip.dst"] for r in lst)
        dst, _ = by_dst.most_common(1)[0]
        ts = [r["t"] for r in lst if r["ip.dst"] == dst]
        peak = maxwin(ts, 1)
        if best is None or peak > best[2] * 1.2:
            best = (kind, dst, peak)
    kind, target, _ = best
    lst = [r for r in units[kind] if r["ip.dst"] == target]
    srcs = collections.Counter(r["ip.src"] for r in lst)
    span = lambda s: max(r["t"] for r in lst if r["ip.src"] == s) - min(r["t"] for r in lst if r["ip.src"] == s) or 1
    attackers = sorted([s for s, n in srcs.items() if n / span(s) > 5], key=ipaddress.ip_address)
    al = [r for r in lst if r["ip.src"] in attackers]
    a0, a1 = al[0]["t"], al[-1]["t"]
    peak, peak_at = per_second_peak([r["t"] for r in al], t0)
    synack = sum(1 for r in rows if r["ip.src"] == target and r["ip.dst"] in attackers
                 and is_true(r["tcp.flags.syn"]) and is_true(r["tcp.flags.ack"]))
    a_syn = sum(1 for r in syn if r["ip.src"] in attackers and r["ip.dst"] == target)
    ttls = {s: sorted({r["ip.ttl"] for r in rows if r["ip.src"] == s}) for s in attackers}
    via = sorted({r["eth.src"] for r in rows if r["ip.src"] in attackers})
    res["dos"] = {
        "type": kind, "target": target, "start_utc": utc(a0), "end_utc": utc(a1),
        "duration_s": round(a1 - a0, 3), "units": len(al),
        "peak_per_s": peak, "peak_interval_utc": f"{utc(peak_at)} - {utc(peak_at + 1)}",
        "avg_per_s": round(len(al) / (a1 - a0), 1),
        "unique_sources": len(attackers), "sources": {s: srcs[s] for s in attackers},
        "syn_from_sources": a_syn, "synack_to_sources": synack,
        "ttl_per_source": ttls, "source_l2_mac": via,
        "spoofed": False if kind == "HTTP flood" or synack >= 0.9 * a_syn else "likely",
        "spoof_reasoning": ("HTTP-запит можливий лише після завершеного 3-way handshake; "
                            f"SYN={a_syn}, SYN-ACK={synack}, кожне джерело має сталий TTL"),
    }

    legit = sorted({r["ip.src"] for r in rows if r["http.request"] and r["ip.dst"] == target
                    and r["ip.src"] not in attackers and r["ip.src"] not in excl}, key=ipaddress.ip_address)
    resp = [r for r in rows if r["http.response.code"] and r["ip.src"] == target and r["ip.dst"] in legit]
    phases = {"before": lambda t: t < a0, "during": lambda t: a0 <= t <= a1 + 1, "after": lambda t: t > a1 + 1}
    imp = {}
    for name, cond in phases.items():
        sel = [r for r in resp if cond(r["t"])]
        imp[name] = {"response_time": rt_stats([float(r["http.time"]) for r in sel if r["http.time"]]),
                     "codes": dict(collections.Counter(r["http.response.code"] for r in sel))}
    req_legit = sum(1 for r in rows if r["http.request"] and r["ip.dst"] == target and r["ip.src"] in legit)
    bad = [r["t"] for r in resp if r["http.response.code"].startswith("5")]
    recovered = next((r["t"] for r in resp if r["t"] > a1 and float(r["http.time"] or 0) < 0.05), None)
    base_syn = [r["t"] for r in syn if r["ip.src"] in legit and r["ip.dst"] == target]
    imp.update({
        "legit_clients": legit, "requests": req_legit, "responses": len(resp),
        "unanswered_requests": req_legit - len(resp),
        "retransmissions_total": sum(1 for r in rows if r["tcp.analysis.retransmission"]),
        "first_5xx_utc": utc(min(bad)) if bad else None, "last_5xx_utc": utc(max(bad)) if bad else None,
        "first_normal_response_after_attack_utc": utc(recovered) if recovered else None,
        "baseline_new_conns_per_min": round(len([t for t in base_syn if t < a0]) / ((a0 - t0) / 60), 1),
        "baseline_max_new_conns_per_client_1s": max(maxwin([r["t"] for r in syn if r["ip.src"] == c
                                                            and r["ip.dst"] == target], 1) for c in legit),
    })
    res["impact"] = imp

    out = json.dumps(res, ensure_ascii=False, indent=2)
    if a.output == "-":
        print(out)
    else:
        open(a.output, "w", encoding="utf-8").write(out + "\n")
        print(f"written {a.output}", file=sys.stderr)


if __name__ == "__main__":
    main()
