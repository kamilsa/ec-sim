#!/usr/bin/env python3
"""Export one Shadow run as a self-contained ec-sim NDJSON trace for NetVis.

The send timestamp is taken at the Gossipsub stream write / RLNC codec write;
the receive timestamp is taken at the matching stream read. Only matched
transfers are animated. An older run without wire events still exports node
progress and reconstruction events.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
from collections import defaultdict, deque
from pathlib import Path

from analyze import iter_host_logs, load_run_meta, parse_event_line


def parse_rate(value: str) -> float:
    amount, unit = value.split()
    return float(amount) * {"Kbit": .001, "Mbit": 1, "Gbit": 1000}[unit]


def connections(run: Path, names: list[str], peers: dict[str, dict]) -> set[tuple[int, int]]:
    """Read configured QUIC peer links (not Shadow's fully connected physical graph)."""
    text = (run / "shadow.yaml").read_text()
    addresses = {peer["addr"]: i for i, name in enumerate(names)
                 if (peer := peers.get(name)) and peer.get("addr")}
    names_by_index = {name: i for i, name in enumerate(names)}
    links: set[tuple[int, int]] = set()
    current = None
    for line in text.splitlines():
        match = re.match(r"  (node\d+):$", line)
        if match:
            current = names_by_index.get(match.group(1))
        if current is None or not line.strip().startswith('args: '):
            continue
        args = shlex.split(line.strip()[6:].strip('"'))
        for arg_index, token in enumerate(args[:-1]):
            if token == "--peer" and (target := addresses.get(args[arg_index + 1])) is not None:
                links.add(tuple(sorted((current, target))))
    return links


def latencies(run: Path, links: set[tuple[int, int]]) -> dict[tuple[int, int], int]:
    """Return configured Shadow link latency in milliseconds for peer links."""
    result: dict[tuple[int, int], int] = {}
    block = None
    fields: dict[str, str] = {}
    for line in (run / "topology.gml").read_text().splitlines():
        if line.strip() == "edge [":
            block, fields = "edge", {}
        elif block == "edge" and line.strip() == "]":
            if "source" in fields and "target" in fields:
                a, b = int(fields["source"]), int(fields["target"])
                key = tuple(sorted((a, b)))
                if a != b and key in links:
                    result[key] = int(fields["latency"].split()[0])
            block = None
        elif block == "edge":
            key, _, value = line.strip().partition(" ")
            fields[key] = value.strip('"')
    return result


def layer_for(topic: str) -> str:
    if topic == "/ec/payload/1":
        return "payload"
    if topic == "/ec-sim/rlnc/1.0.0":
        return "rlnc"
    if topic == "/ec/payload_chunks/1":
        return "partial"
    if "rs" in topic or "column" in topic:
        return "shard"
    return "chunk"


def shard_index(topic: str) -> int | None:
    match = re.search(r"/(?:payload_column|payload_chunk_subnet)/(\d+)/1$", topic)
    return int(match.group(1)) if match else None


def export(run: Path, output: Path) -> dict[str, int]:
    meta = load_run_meta(run)
    logs = iter_host_logs(run)
    if not logs:
        raise ValueError(f"no host logs in {run}")
    names = [name for name, _ in logs]
    index = {name: i for i, name in enumerate(names)}
    origin_index = index.get("node000", 0)
    peer_list_path = run / "peers.json"
    peers = ({p["name"]: p for p in json.loads(peer_list_path.read_text())["peers"]}
             if peer_list_path.exists() else {})
    peer_names = {p["peer_id"]: name for name, p in peers.items()}
    regions = json.loads((run / "regions.json").read_text())
    bandwidths = json.loads((run / "bandwidths.json").read_text())
    links = connections(run, names, peers) if peers else set()
    nodes = []
    for name in names:
        bw = bandwidths[name]
        nodes.append({"name": name, "props": {
            "country": regions.get(name, ""),
            "upload_bw_mbps": parse_rate(bw["up"]),
            "download_bw_mbps": parse_rate(bw["down"]),
            "role": "builder" if name == "node000" else
                    "subnet subscriber" if bw.get("rs_subnet_subscriber") else
                    "supernode" if bw.get("supernode") else "node",
        }})

    events: list[dict] = []
    sends: dict[tuple[str, str, str], deque[dict]] = defaultdict(deque)
    receives: list[dict] = []
    for name, path in logs:
        for line in path.read_text(errors="replace").splitlines():
            ev = parse_event_line(line)
            if ev is None:
                continue
            kind = ev["kind"]
            ev["node"] = index[name]
            if kind == "wire_send" and "peer" in ev:
                sends[(name, str(ev["peer"]), str(ev["id"]))].append(ev)
            elif kind == "wire_recv" and "peer" in ev:
                receives.append(ev)
            elif kind in ("wire_send", "wire_recv"):
                continue
            elif kind in ("payload_published", "payload_received", "payload_reconstructed",
                          "chunk_received", "shard_received", "rlnc_packet", "payload_bridged",
                          "reconstructed_chunk_idontwant_sent"):
                events.append(ev)

    # Hosts are scanned by name, not by global time. Sort each sender's queue
    # so duplicate content can be matched deterministically to receive events.
    for queue in sends.values():
        ordered = sorted(queue, key=lambda event: event["t_us"])
        queue.clear()
        queue.extend(ordered)

    transfers = 0
    unmatched = 0
    for ev in sorted(receives, key=lambda e: e["t_us"]):
        receiver = names[ev["node"]]
        source = peer_names.get(ev.get("peer"))
        if source is None or receiver not in peers or source not in index:
            unmatched += 1
            continue
        queue = sends[(source, peers[receiver]["peer_id"], str(ev["id"]))]
        # Repeated identical messages to the same peer match in order.
        if not queue:
            unmatched += 1
            continue
        if queue[0]["t_us"] > ev["t_us"]:
            unmatched += 1
            continue
        if queue[0].get("topic") != ev.get("topic"):
            unmatched += 1
            continue
        sent = queue.popleft()
        events.append({"kind": "transfer", "node": index[source], "to": ev["node"],
                       "t_us": sent["t_us"], "arrival_us": ev["t_us"],
                       "bytes": ev["bytes"], "layer": layer_for(str(ev["topic"])),
                       "index": ev.get("index", shard_index(str(ev["topic"]))), "id": ev["id"]})
        transfers += 1

    unmatched_sends = sum(map(len, sends.values()))

    # When wire events exist, the observed propagation graph is much clearer
    # than the thousands of configured QUIC peers. Legacy runs retain their
    # configured peer graph because they have no observed transfers.
    observed_links = {tuple(sorted((ev["node"], ev["to"]))) for ev in events
                      if ev["kind"] == "transfer"}
    visible_links = observed_links if observed_links else links
    latency = latencies(run, visible_links) if visible_links else {}

    published = [e["t_ms"] * 1000 for e in events if e["kind"] == "payload_published"]
    if not events:
        raise ValueError(f"no payload or transfer events in {run}")
    origin_us = min(published) if published else min(e.get("t_us", e.get("t_ms", 0) * 1000) for e in events)
    for ev in events:
        ev["t"] = int(ev.pop("t_us", ev.get("t_ms", 0) * 1000) - origin_us)
        if "arrival_us" in ev:
            ev["arrival"] = int(ev.pop("arrival_us") - origin_us)
        ev.pop("t_ms", None)
    events.sort(key=lambda e: (e["t"], e["node"]))

    header = {"v": 1, "decoderName": "ec-sim", "nodes": nodes,
              "edges": [{"source": a, "target": b, "latency": latency.get((a, b), 0) * 1000}
                        for a, b in sorted(visible_links)],
              "meta": {**meta, "originNode": origin_index}}
    with output.open("w") as stream:
        stream.write(json.dumps(header) + "\n")
        for ev in events:
            stream.write(json.dumps(ev) + "\n")
    return {"events": len(events), "transfers": transfers, "unmatched_receives": unmatched,
            "unmatched_sends": unmatched_sends}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="Shadow output directory")
    parser.add_argument("output", type=Path, nargs="?", help="destination .ndjson file")
    args = parser.parse_args()
    destination = args.output or args.run / "ec-sim.netviz.ndjson"
    result = export(args.run, destination)
    print(f"{destination}: {result}")
