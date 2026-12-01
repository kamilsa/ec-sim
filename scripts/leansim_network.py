#!/usr/bin/env python3
"""Export a leansim network (hosts, geo latency, bandwidth, peer graph) for ec-sim.

Rebuilds one seed of a leansim node-map network with leansim's own launcher,
the same way leansim's subnet-proof campaign does (`make_mixed_case`), and
writes what ec-sim's launcher needs to run on that network:

  <out>/network.json   one entry per leansim host: country, bandwidth,
                       validator count, and the peers it dials (each
                       undirected pair dialed once), plus checksums of
                       every input
  <out>/topology.gml   leansim's physical latency graph, as leansim writes it

Usage:
  python3 scripts/leansim_network.py ~/dev/leansim \\
      sweeps/32k-mix/jobs/gossip-m8.toml 42 networks/mix3713-s42

The network TOML is read relative to the leansim checkout; its node_map is
looked up next to the TOML first, then in the checkout root. Nothing in the
leansim checkout is written.
"""

from __future__ import annotations

import hashlib
import json
import runpy
import sys
import tomllib
from pathlib import Path


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def export(leansim: Path, network_toml: Path, seed: int, out: Path) -> dict:
    shadow = runpy.run_path(str(leansim / "shadow-sim.py"), run_name="leansim_shadow_sim")
    raw = tomllib.loads(network_toml.read_text())
    exp = {k: v for k, v in raw.items() if k not in shadow["RUNNER_SECTIONS"]}
    if not exp.get("node_map") or not exp.get("all_hosts"):
        raise SystemExit("the leansim network needs node_map and all_hosts = true")
    node_map = network_toml.parent / exp["node_map"]
    if not node_map.is_file():
        node_map = leansim / exp["node_map"]
    exp.update(node_map=str(node_map.resolve()), geo_seed=seed)
    exp = shadow["experiment_defaults"](exp)
    shadow["validate_experiment"](exp)
    nodes = shadow["assign_nodes"](exp)
    if exp["use_geo_latency"]:
        countries, latency = shadow["assign_countries"](len(nodes), seed)
    else:
        countries, latency = None, None
    supernodes = shadow["supernode_ids"](nodes, exp)
    by_addr = {node["listen_addr"]: node["node_id"] for node in nodes}
    pairs: set[tuple[int, int]] = set()
    hosts = []
    for index, node in enumerate(nodes):
        i = node["node_id"]
        if i != index:
            raise SystemExit("leansim node ids are not dense and ordered")
        dials = []
        for addr in node["seed_addrs"]:
            j = by_addr[addr]
            pair = (min(i, j), max(i, j))
            if pair not in pairs:
                pairs.add(pair)
                dials.append(j)
        is_super = i in supernodes
        hosts.append({
            "id": i,
            "country": countries[i] if countries else None,
            "supernode": is_super,
            "uplink_mbps": exp["supernode_uplink_mbps"] if is_super else exp["network_defaults"]["uplink_mbps"],
            "downlink_mbps": exp["supernode_downlink_mbps"] if is_super else exp["network_defaults"]["downlink_mbps"],
            "validators": len(node["validator_ids"]),
            "dials": dials,
        })

    out.mkdir(parents=True, exist_ok=True)
    shadow["write_topology"](out / "topology.gml", nodes, exp, countries, latency)
    network = {
        "source": {
            "leansim_shadow_sim_sha256": sha256(leansim / "shadow-sim.py"),
            "network_toml": str(network_toml),
            "network_toml_sha256": sha256(network_toml),
            "node_map_sha256": sha256(Path(exp["node_map"])),
            "country_latencies_sha256": sha256(leansim / "data" / "country_latencies.json"),
            "weights_sha256": sha256(leansim / "data" / "weights.json"),
            "seed": seed,
            "topology_gml_sha256": sha256(out / "topology.gml"),
        },
        "edges": len(pairs),
        "hosts": hosts,
    }
    (out / "network.json").write_text(json.dumps(network, indent=1) + "\n")
    return network


def main(argv: list[str]) -> None:
    if len(argv) != 4:
        raise SystemExit(__doc__)
    leansim = Path(argv[0]).expanduser().resolve()
    network_toml = Path(argv[1]).expanduser()
    if not network_toml.is_absolute():
        network_toml = leansim / network_toml
    network = export(leansim, network_toml, int(argv[2]), Path(argv[3]).expanduser().resolve())
    hosts = network["hosts"]
    print(f"{len(hosts)} hosts, {network['edges']} peer pairs, "
          f"{sum(h['supernode'] for h in hosts)} supernodes, "
          f"{sum(1 for h in hosts if h['validators'])} validator hosts; "
          f"topology.gml {network['source']['topology_gml_sha256'][:16]}")


if __name__ == "__main__":
    main(sys.argv[1:])
