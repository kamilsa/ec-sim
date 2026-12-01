"""Small real-libp2p propagation run, opt-in (requires built ec-sim binary)."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_export_netviz import export


ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target" / "debug" / "ec-sim"


class LiveNetvizTests(unittest.TestCase):
    @unittest.skipUnless(BIN.exists(), "build ec-sim with cargo build first")
    def test_real_gossipsub_forwarding_chain(self) -> None:
        self.run_chain("gossipsub", 23157)

    @unittest.skipUnless(BIN.exists(), "build ec-sim with cargo build first")
    def test_real_rlnc_forwarding_chain(self) -> None:
        self.run_chain("rlnc", 23167)

    @unittest.skipUnless(BIN.exists(), "build ec-sim with cargo build first")
    def test_chunk_and_shard_modes_forward_data(self) -> None:
        for offset, mode in enumerate(("gossipsub-chunked", "gossipsub-rs",
                                       "rs-subnets", "chunk-subnets", "rs-partial")):
            with self.subTest(mode=mode):
                self.run_chain(mode, 23177 + offset * 10)

    @unittest.skipUnless(BIN.exists(), "build ec-sim with cargo build first")
    def test_hybrid_mode_forwards_payload_and_shards(self) -> None:
        self.run_chain("hybrid", 23237)

    @unittest.skipUnless(BIN.exists(), "build ec-sim with cargo build first")
    def test_waggle_mode_forwards_chunks(self) -> None:
        self.run_chain("waggle", 23247)

    @unittest.skipUnless(BIN.exists(), "build ec-sim with cargo build first")
    def test_signed_chunks_reach_the_end_of_the_chain(self) -> None:
        cases = (
            ("waggle", None, False),
            ("waggle", 3100, True),
            ("gossipsub-chunked", None, False),
            ("chunk-subnets", 3100, False),
        )
        for offset, (mode, size, pull_only) in enumerate(cases):
            with self.subTest(mode=mode, size=size, pull_only=pull_only):
                args = ["--sign-chunks"]
                if size is not None:
                    args += ["--chunk-signature-size", str(size)]
                if pull_only:
                    args += ["--waggle-push-peers", "0"]
                self.run_chain(mode, 23257 + offset * 10, args, size or 2400)

    @unittest.skipUnless(BIN.exists(), "build ec-sim with cargo build first")
    def test_waggle_signature_reuse_works_for_push_and_pull(self) -> None:
        for offset, pull_only in enumerate((False, True)):
            with self.subTest(pull_only=pull_only):
                args = ["--sign-chunks", "--waggle-reuse-signature"]
                if pull_only:
                    args += ["--waggle-push-peers", "0"]
                self.run_chain("waggle", 23307 + offset * 10, args, 2400, True)

    def run_chain(self, mode: str, base_port: int, extra_args: list[str] | None = None,
                  signature_size: int = 0, reuse_signature: bool = False) -> None:
        ids = subprocess.check_output([str(BIN), "--dump-peer-ids", "51,52,53"], text=True).splitlines()
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp)
            hosts = run / "shadow.data" / "hosts"
            addresses = [f"/ip4/127.0.0.1/udp/{base_port + i}/quic-v1" for i in range(3)]
            peers = [{"name": f"node{i:03}", "peer_id": ids[i], "addr": addresses[i]}
                     for i in range(3)]
            (run / "peers.json").write_text(json.dumps({"peers": peers}))
            (run / "regions.json").write_text(json.dumps({f"node{i:03}": "europe" for i in range(3)}))
            (run / "bandwidths.json").write_text(json.dumps({f"node{i:03}": {
                "up": "25 Mbit", "down": "50 Mbit", "supernode": False,
            } for i in range(3)}))
            (run / "run-meta.json").write_text(json.dumps({"mode": mode, "rlnc_chunks": 2,
                                                           "gossipsub_chunk_count": 2}))
            (run / "shadow.yaml").write_text('  node000:\n    args: "--peer ' + addresses[1] + '"\n'
                                              '  node001:\n    args: "--peer ' + addresses[0]
                                              + ' --peer ' + addresses[2] + '"\n'
                                              '  node002:\n    args: "--peer ' + addresses[1] + '"\n')
            (run / "topology.gml").write_text('  edge [\n    source 0\n    target 1\n    latency "1 ms"\n  ]\n'
                                              '  edge [\n    source 1\n    target 2\n    latency "1 ms"\n  ]\n')
            processes = []
            for i in range(3):
                host = hosts / f"node{i:03}"
                host.mkdir(parents=True)
                out = (host / "ec-sim.1000.stdout").open("w")
                cmd = [str(BIN), "--mode", mode, "--seed", str(51 + i),
                       "--listen-port", str(base_port + i), "--payload-size-kib", "1",
                       "--warmup-secs", "2", "--observe-secs", "2",
                       "--execution-mesh-n-low", "1", "--execution-mesh-outbound-min", "1",
                       "--rlnc-chunks", "2", "--rlnc-fanout", "1",
                       "--gossipsub-chunk-count", "2",
                       "--waggle-chunk-count", "2"]
                cmd.extend(extra_args or [])
                for profile in ("chunked", "gossipsub-rs", "subnet", "chunk-subnet", "partial"):
                    cmd.extend([f"--{profile}-mesh-n-low", "1",
                                f"--{profile}-mesh-outbound-min", "1"])
                # Waggle keeps one connection per peer, so only node001 dials.
                dials = ([0, 2] if i == 1 else []) if mode == "waggle" else ([0, 2] if i == 1 else [1])
                for target in dials:
                    cmd.extend(["--peer", addresses[target]])
                if i == 0:
                    cmd.append("--builder")
                if mode == "hybrid":
                    cmd.append("--rs-subnet-subscriber")
                processes.append((subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT), out))
            try:
                for process, out in processes:
                    self.assertEqual(process.wait(timeout=65), 0)
                    out.close()
                destination = run / "trace.ndjson"
                stats = export(run, destination)
                transfers = [json.loads(line) for line in destination.read_text().splitlines()[1:]
                             if '"kind": "transfer"' in line]
                self.assertGreater(stats["transfers"], 1, stats)
                self.assertTrue(any(t["node"] == 0 and t["to"] == 1 for t in transfers), stats)
                self.assertTrue(any(t["node"] == 1 and t["to"] == 2 for t in transfers), stats)
                self.assertTrue(all(t["t"] <= t["arrival"] for t in transfers), stats)
                if mode == "rlnc":
                    self.assertTrue(all(t["layer"] == "rlnc" for t in transfers), stats)
                if mode == "hybrid":
                    self.assertTrue(any(t["layer"] == "payload" for t in transfers), stats)
                    self.assertTrue(any(t["layer"] == "shard" for t in transfers), stats)
                if mode in ("gossipsub-chunked", "gossipsub-rs", "chunk-subnets", "rs-subnets"):
                    self.assertTrue(any(isinstance(t["index"], int) for t in transfers), stats)
                if mode == "waggle":
                    # The chunks ride waggle, one per message, so every
                    # transfer that carries one has its index.
                    self.assertEqual({t["layer"] for t in transfers}, {"chunk"}, stats)
                    self.assertTrue(any(isinstance(t["index"], int) for t in transfers), stats)
                if mode == "waggle" or signature_size:
                    for i in range(3):
                        log = (hosts / f"node{i:03}" / "ec-sim.1000.stdout").read_text()
                        self.assertIn("EVENT kind=payload_reconstructed", log, f"node{i:03}")
                if reuse_signature:
                    for source in (0, 1):
                        link = sorted((t for t in transfers if t["node"] == source
                                       and t["to"] == source + 1), key=lambda t: t["t"])
                        self.assertEqual({t["index"] for t in link}, {0, 1}, stats)
                        self.assertEqual([t["bytes"] >= signature_size for t in link],
                                         [True, False], stats)
                elif signature_size and mode == "waggle":
                    self.assertTrue(all(t["bytes"] >= signature_size for t in transfers), stats)
                elif signature_size:
                    # A 512-byte chunk, 56-byte bincode header and one 32-byte proof node.
                    self.assertEqual({t["bytes"] for t in transfers},
                                     {512 + 56 + 32 + signature_size})
            finally:
                for process, out in processes:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
                    out.close()


if __name__ == "__main__":
    unittest.main()
