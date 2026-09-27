"""Wire-level send/receive matching and trace export."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from export_netviz import export


class NetvizExportTests(unittest.TestCase):
    def test_hop_chain_uses_the_forwarders_stream_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            peers = [f"peer{i}" for i in range(3)]
            addresses = [f"/ip4/11.0.0.{i+1}/udp/9000/quic-v1" for i in range(3)]
            for i in range(3):
                (run / "shadow.data" / "hosts" / f"node{i:03d}").mkdir(parents=True)
            (run / "peers.json").write_text(json.dumps({"peers": [
                {"name": f"node{i:03d}", "peer_id": peers[i], "addr": addresses[i]}
                for i in range(3)]}))
            (run / "regions.json").write_text(json.dumps({f"node{i:03d}": "europe" for i in range(3)}))
            (run / "bandwidths.json").write_text(json.dumps({f"node{i:03d}": {
                "up": "25 Mbit", "down": "50 Mbit", "supernode": False,
            } for i in range(3)}))
            (run / "run-meta.json").write_text(json.dumps({"mode": "gossipsub"}))
            (run / "shadow.yaml").write_text('  node000:\n    args: "--peer ' + addresses[1] + '"\n'
                                              '  node001:\n    args: "--peer ' + addresses[2] + '"\n'
                                              '  node002:\n')
            (run / "topology.gml").write_text('')
            lines = [
                ["EVENT kind=payload_published t_ms=1000 bytes=100 hash=abc",
                 f"EVENT kind=wire_send t_ms=1000 t_us=1000100 peer={peers[1]} id=msg topic=/ec/payload/1 bytes=100"],
                [f"EVENT kind=wire_recv t_ms=1000 t_us=1000500 peer={peers[0]} id=msg topic=/ec/payload/1 bytes=100",
                 f"EVENT kind=wire_send t_ms=1000 t_us=1000900 peer={peers[2]} id=msg topic=/ec/payload/1 bytes=100"],
                [f"EVENT kind=wire_recv t_ms=1001 t_us=1001400 peer={peers[1]} id=msg topic=/ec/payload/1 bytes=100"],
            ]
            for i, block in enumerate(lines):
                (run / "shadow.data" / "hosts" / f"node{i:03d}" / "ec-sim.1000.stdout").write_text("\n".join(block))
            out = run / "trace.ndjson"
            stats = export(run, out)
            transfers = [json.loads(line) for line in out.read_text().splitlines()[1:]
                         if '"kind": "transfer"' in line]
            self.assertEqual(stats["transfers"], 2)
            self.assertEqual([(t["node"], t["to"], t["t"], t["arrival"]) for t in transfers],
                             [(0, 1, 100, 500), (1, 2, 900, 1400)])

    def test_pairs_actual_send_and_receive_and_keeps_unpaired_events_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run / "shadow.data" / "hosts" / "node000").mkdir(parents=True)
            (run / "shadow.data" / "hosts" / "node001").mkdir(parents=True)
            peer0, peer1 = "peer0", "peer1"
            (run / "peers.json").write_text(json.dumps({"peers": [
                {"name": "node000", "peer_id": peer0, "addr": "/ip4/11.0.0.1/udp/9000/quic-v1"},
                {"name": "node001", "peer_id": peer1, "addr": "/ip4/11.0.0.2/udp/9000/quic-v1"},
            ]}))
            (run / "regions.json").write_text(json.dumps({"node000": "europe", "node001": "asia"}))
            (run / "bandwidths.json").write_text(json.dumps({name: {
                "up": "25 Mbit", "down": "50 Mbit", "supernode": False,
            } for name in ("node000", "node001")}))
            (run / "run-meta.json").write_text(json.dumps({"mode": "gossipsub"}))
            (run / "shadow.yaml").write_text('  node000:\n    args: "--peer /ip4/11.0.0.2/udp/9000/quic-v1"\n  node001:\n')
            (run / "topology.gml").write_text('  edge [\n    source 0\n    target 1\n    latency "40 ms"\n  ]\n')
            (run / "shadow.data" / "hosts" / "node000" / "ec-sim.1000.stdout").write_text(
                "EVENT kind=payload_published t_ms=1000 bytes=256 hash=aaa\n"
                f"EVENT kind=wire_send t_ms=1000 t_us=1000100 peer={peer1} id=abc topic=/ec/payload/1 bytes=256\n"
                f"EVENT kind=wire_send t_ms=1000 t_us=1000200 peer={peer1} id=orphan topic=/ec/payload/1 bytes=256\n")
            (run / "shadow.data" / "hosts" / "node001" / "ec-sim.1000.stdout").write_text(
                f"EVENT kind=wire_recv t_ms=1000 t_us=1000700 peer={peer0} id=abc topic=/ec/payload/1 bytes=256\n"
                "EVENT kind=payload_reconstructed t_ms=1001 bytes=256 hash=aaa\n")
            out = run / "trace.ndjson"
            stats = export(run, out)
            header, *events = [json.loads(line) for line in out.read_text().splitlines()]
            transfers = [ev for ev in events if ev["kind"] == "transfer"]
            self.assertEqual(stats["transfers"], 1)
            self.assertEqual(stats["unmatched_sends"], 1)
            self.assertEqual((transfers[0]["node"], transfers[0]["to"]), (0, 1))
            self.assertEqual((transfers[0]["t"], transfers[0]["arrival"]), (100, 700))
            self.assertEqual(header["edges"][0]["latency"], 40_000)
            self.assertEqual(header["decoderName"], "ec-sim")


if __name__ == "__main__":
    unittest.main()
