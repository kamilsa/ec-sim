import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "shadow-sim.py"
SPEC = importlib.util.spec_from_file_location("shadow_sim", SCRIPT)
assert SPEC and SPEC.loader
shadow_sim = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(shadow_sim)


def nodes(count: int) -> list:
    return [shadow_sim.Node(i, f"node{i:03d}", i == 0) for i in range(count)]


class HybridSubscriberSelectionTests(unittest.TestCase):
    def test_fraction_selection_is_deterministic_and_includes_builder(self) -> None:
        first = nodes(8)
        second = nodes(8)

        first_selected = shadow_sim.assign_hybrid_subscribers(
            first, "hybrid", "fraction", 0.5, 42)
        second_selected = shadow_sim.assign_hybrid_subscribers(
            second, "hybrid", "fraction", 0.5, 42)

        self.assertEqual([node.name for node in first_selected], [node.name for node in second_selected])
        self.assertEqual(len(first_selected), 4)
        self.assertTrue(first[0].is_rs_subnet_subscriber)

    def test_fraction_must_select_at_least_two_nodes(self) -> None:
        with self.assertRaises(SystemExit):
            shadow_sim.assign_hybrid_subscribers(nodes(8), "hybrid", "fraction", 0.1, 42)

    def test_supernode_selection_includes_builder(self) -> None:
        selected_nodes = nodes(5)
        selected_nodes[3].is_supernode = True

        selected = shadow_sim.assign_hybrid_subscribers(
            selected_nodes, "hybrid", "supernodes", 0.0, 42)

        self.assertEqual([node.name for node in selected], ["node000", "node003"])
        self.assertTrue(selected_nodes[0].is_rs_subnet_subscriber)
        self.assertTrue(selected_nodes[3].is_rs_subnet_subscriber)

    def test_hybrid_node_argument_includes_the_subscriber_flag(self) -> None:
        node = nodes(1)[0]
        node.is_rs_subnet_subscriber = True
        args = shadow_sim.build_args(node, {"sim": {"mode": "hybrid", "seed": 42}}, [])
        self.assertIn("--rs-subnet-subscriber", args)

    def test_mesh_profiles_are_emitted_independently(self) -> None:
        args = shadow_sim.build_args(nodes(1)[0], {"sim": {
            "mode": "hybrid",
            "seed": 42,
            "execution_mesh_n": 40,
            "execution_mesh_n_low": 30,
            "execution_mesh_n_high": 50,
            "execution_mesh_outbound_min": 10,
            "chunked_mesh_n": 16,
            "chunked_mesh_n_low": 12,
            "chunked_mesh_n_high": 20,
            "chunked_mesh_outbound_min": 4,
            "subnet_mesh_n": 8,
            "subnet_mesh_n_low": 4,
            "subnet_mesh_n_high": 12,
            "subnet_mesh_outbound_min": 2,
            "partial_mesh_n": 20,
            "partial_mesh_n_low": 10,
            "partial_mesh_n_high": 30,
            "partial_mesh_outbound_min": 4,
            "chunk_subnet_mesh_n": 6,
            "chunk_subnet_mesh_n_low": 5,
            "chunk_subnet_mesh_n_high": 9,
            "chunk_subnet_mesh_outbound_min": 3,
        }}, [])

        self.assertIn("--execution-mesh-n 40", args)
        self.assertIn("--chunked-mesh-n 16", args)
        self.assertIn("--subnet-mesh-n 8", args)
        self.assertIn("--partial-mesh-n 20", args)
        self.assertNotIn("--mesh-n", args)

    def test_chunk_subnet_mesh_flags_use_dashes_not_underscores(self) -> None:
        args = shadow_sim.build_args(nodes(1)[0], {"sim": {
            "mode": "chunk-subnets",
            "seed": 42,
            "chunk_subnet_mesh_n": 6,
            "chunk_subnet_mesh_n_low": 5,
            "chunk_subnet_mesh_n_high": 9,
            "chunk_subnet_mesh_outbound_min": 3,
        }}, [])

        self.assertIn("--chunk-subnet-mesh-n 6", args)
        self.assertIn("--chunk-subnet-mesh-n-low 5", args)
        self.assertIn("--chunk-subnet-mesh-n-high 9", args)
        self.assertIn("--chunk-subnet-mesh-outbound-min 3", args)
        self.assertNotIn("chunk_subnet", args)

    def test_chunk_subnets_mode_reuses_the_chunked_chunk_settings(self) -> None:
        args = shadow_sim.build_args(nodes(1)[0], {"sim": {
            "mode": "chunk-subnets",
            "seed": 42,
            "gossipsub_chunk_count": 128,
            "chunked_send_idontwant": True,
        }}, [])

        self.assertIn("--mode chunk-subnets", args)
        self.assertIn("--gossipsub-chunk-count 128", args)
        self.assertIn("--chunked-send-idontwant", args)

    def test_chunk_subnets_rejects_a_chunk_count_above_the_topic_cap(self) -> None:
        sim = {"mode": "chunk-subnets", "seed": 42,
               "gossipsub_chunk_count": shadow_sim.MAX_CHUNK_SUBNETS + 1}
        with self.assertRaises(SystemExit):
            shadow_sim.gossipsub_chunk_count_setting(sim)

    def test_gossipsub_rs_emits_its_rate_and_mesh_flags(self) -> None:
        args = shadow_sim.build_args(nodes(1)[0], {"sim": {
            "mode": "gossipsub-rs",
            "seed": 42,
            "gossipsub_rs_data_shards": 64,
            "gossipsub_rs_total_shards": 80,
            "gossipsub_rs_mesh_n": 10,
            "gossipsub_rs_mesh_n_low": 6,
            "gossipsub_rs_mesh_n_high": 14,
            "gossipsub_rs_mesh_outbound_min": 4,
        }}, [])

        self.assertIn("--mode gossipsub-rs", args)
        self.assertIn("--gossipsub-rs-data-shards 64", args)
        self.assertIn("--gossipsub-rs-total-shards 80", args)
        self.assertIn("--gossipsub-rs-mesh-n 10", args)
        self.assertIn("--gossipsub-rs-mesh-outbound-min 4", args)
        self.assertNotIn("gossipsub_rs", args)

    def test_gossipsub_rs_defaults_to_64_of_128(self) -> None:
        self.assertEqual(
            shadow_sim.gossipsub_rs_shard_settings({"mode": "gossipsub-rs"}), (64, 128))

    def test_gossipsub_rs_rejects_rates_reed_solomon_cannot_represent(self) -> None:
        for data, total in [
            (64, 64),                              # no parity shards
            (64, 32),                              # total below data
            (64, shadow_sim.MAX_TOTAL_SHARDS + 1),  # beyond GF(2^8)
            (0, 128),                              # no data shards
        ]:
            with self.subTest(data=data, total=total), self.assertRaises(SystemExit):
                shadow_sim.gossipsub_rs_shard_settings({
                    "mode": "gossipsub-rs",
                    "gossipsub_rs_data_shards": data,
                    "gossipsub_rs_total_shards": total,
                })

    def test_chunked_mode_allows_chunk_counts_above_the_subnet_cap(self) -> None:
        # Only chunk-subnets spends a gossipsub topic per chunk.
        count = shadow_sim.MAX_CHUNK_SUBNETS + 1
        sim = {"mode": "gossipsub-chunked", "seed": 42, "gossipsub_chunk_count": count}
        self.assertEqual(shadow_sim.gossipsub_chunk_count_setting(sim), count)

    def test_generic_mesh_settings_are_rejected(self) -> None:
        with self.assertRaises(SystemExit):
            shadow_sim.mesh_settings({"mesh_n": 8}, "execution")

    def test_chunked_mode_emits_its_chunk_and_lazy_gossip_settings(self) -> None:
        args = shadow_sim.build_args(nodes(1)[0], {"sim": {
            "mode": "gossipsub-chunked",
            "seed": 42,
            "gossipsub_chunk_count": 96,
            "chunked_send_idontwant": True,
            "chunked_gossip_lazy": 7,
        }}, [])

        self.assertIn("--mode gossipsub-chunked", args)
        self.assertIn("--gossipsub-chunk-count 96", args)
        self.assertIn("--chunked-send-idontwant", args)
        self.assertIn("--chunked-gossip-lazy 7", args)

    def test_chunked_mode_rejects_non_boolean_idontwant_setting(self) -> None:
        with self.assertRaises(SystemExit):
            shadow_sim.build_args(nodes(1)[0], {"sim": {
                "mode": "gossipsub-chunked", "seed": 42, "chunked_send_idontwant": 1,
            }}, [])

    def test_chunked_mode_rejects_non_positive_chunk_count(self) -> None:
        with self.assertRaises(SystemExit):
            shadow_sim.build_args(nodes(1)[0], {"sim": {
                "mode": "gossipsub-chunked", "seed": 42, "gossipsub_chunk_count": 0,
            }}, [])


class ChunkSigningSettingsTests(unittest.TestCase):
    def test_signing_flags_are_passed_to_nodes(self) -> None:
        sim = {"mode": "waggle", "seed": 42}
        self.assertEqual(shadow_sim.chunk_signing_settings(sim),
                         {"sign_chunks": False, "chunk_signature_size": 2400})
        args = shadow_sim.build_args(nodes(1)[0], {"sim": sim}, [])
        self.assertNotIn("--sign-chunks", args)
        self.assertIn("--chunk-signature-size 2400", args)
        for mode in ("waggle", "gossipsub-chunked", "chunk-subnets"):
            args = shadow_sim.build_args(nodes(1)[0], {"sim": {
                **sim, "mode": mode, "sign_chunks": True, "chunk_signature_size": 3100,
            }}, [])
            self.assertIn("--sign-chunks", args)
            self.assertIn("--chunk-signature-size 3100", args)

    def test_signing_rejects_invalid_settings(self) -> None:
        for override in ({"sign_chunks": "true"}, {"chunk_signature_size": 0},
                         {"chunk_signature_size": True}, {"mode": "gossipsub"},
                         {"chunk_signature_size": 16 * 1024 * 1024}):
            with self.subTest(override=override), self.assertRaises(SystemExit):
                shadow_sim.chunk_signing_settings({
                    "mode": "gossipsub-chunked", "sign_chunks": True, **override,
                })


class WaggleSettingsTests(unittest.TestCase):
    def test_waggle_mode_is_accepted_and_the_old_ones_are_gone(self) -> None:
        self.assertEqual(shadow_sim.mode_setting({"mode": "waggle"}), "waggle")
        for mode in ("waggle-chunked", "waggle-rs"):
            with self.subTest(mode=mode), self.assertRaises(SystemExit):
                shadow_sim.mode_setting({"mode": mode})

    def test_defaults_are_lighthouses_constants(self) -> None:
        self.assertEqual(shadow_sim.waggle_settings({"mode": "waggle"}), {
            "waggle_chunk_count": 64,
            "waggle_push_peers": 2,
            "waggle_push_phase_ms": 250,
            "waggle_max_push_share": 2,
            "waggle_request_delay_ms": 100,
            "waggle_request_timeout_ms": 500,
            "waggle_request_timeout_per_byte_us": 16,
            "waggle_announce_interval_ms": 50,
            "waggle_max_requests_per_peer": 1,
            "waggle_max_unanswered_requests": 1,
            "waggle_turn_request_delay_ms": 200,
            "waggle_turn_taking": False,
            "waggle_reuse_signature": False,
        })

    def test_signature_reuse_is_opt_in_and_requires_signed_waggle(self) -> None:
        sim = {"mode": "waggle", "seed": 42, "sign_chunks": True}
        args = shadow_sim.build_args(nodes(1)[0], {"sim": sim}, [])
        self.assertNotIn("--waggle-reuse-signature", args)
        enabled = {**sim, "waggle_reuse_signature": True}
        args = shadow_sim.build_args(nodes(1)[0], {"sim": enabled}, [])
        self.assertIn("--waggle-reuse-signature", args)
        for override in ({"sign_chunks": False}, {"mode": "gossipsub-chunked"},
                         {"waggle_reuse_signature": "true"}):
            with self.subTest(override=override), self.assertRaises(SystemExit):
                shadow_sim.waggle_settings({**enabled, **override})

    def test_turn_taking_is_a_boolean_flag(self) -> None:
        args = shadow_sim.build_args(nodes(1)[0], {"sim": {
            "mode": "waggle", "seed": 42, "waggle_turn_taking": True,
            "waggle_turn_request_delay_ms": 150,
        }}, [])
        self.assertIn("--waggle-turn-taking true", args)
        self.assertIn("--waggle-turn-request-delay-ms 150", args)
        self.assertIn("--waggle-turn-taking false", shadow_sim.build_args(
            nodes(1)[0], {"sim": {"mode": "waggle", "seed": 42}}, []))
        with self.assertRaises(SystemExit):
            shadow_sim.waggle_settings({"mode": "waggle", "waggle_turn_taking": "yes"})

    def test_waggle_settings_are_emitted_with_dashes(self) -> None:
        args = shadow_sim.build_args(nodes(1)[0], {"sim": {
            "mode": "waggle",
            "seed": 42,
            "waggle_chunk_count": 128,
            "waggle_push_peers": 0,
        }}, [])

        self.assertIn("--mode waggle", args)
        self.assertIn("--waggle-chunk-count 128", args)
        # Zero push peers is pull-only dissemination, not an error.
        self.assertIn("--waggle-push-peers 0", args)
        self.assertIn("--waggle-request-timeout-per-byte-us 16", args)
        self.assertNotIn("waggle_", args)

    def test_waggle_keys_are_independent_of_the_gossipsub_ones(self) -> None:
        args = shadow_sim.build_args(nodes(1)[0], {"sim": {
            "mode": "waggle", "seed": 42, "gossipsub_chunk_count": 16,
        }}, [])
        self.assertIn("--waggle-chunk-count 64", args)

    def test_waggle_rejects_invalid_settings(self) -> None:
        for key, value in [
            ("waggle_chunk_count", 0),
            ("waggle_chunk_count", 48),
            ("waggle_chunk_count", 512),
            ("waggle_max_push_share", 0),
            ("waggle_max_requests_per_peer", 0),
            ("waggle_max_unanswered_requests", 0),
            ("waggle_push_peers", -1),
            ("waggle_request_delay_ms", True),
            ("payload_size_kib", 10 * 1024 + 1),
        ]:
            with self.subTest(key=key, value=value), self.assertRaises(SystemExit):
                shadow_sim.waggle_settings({"mode": "waggle", key: value})
        # The payload bound only applies to waggle.
        shadow_sim.waggle_settings({"mode": "gossipsub", "payload_size_kib": 16 * 1024})

    def test_one_dial_per_pair_keeps_the_peer_graph(self) -> None:
        def dial_pairs(one_dial_per_pair: bool) -> list[tuple[int, int]]:
            hosts = nodes(8)
            for node in hosts:
                node.ip = f"10.0.0.{node.index}"
            by_addr = {f"/ip4/{n.ip}/udp/{shadow_sim.CL_PORT}/quic-v1": n.index for n in hosts}
            dials = shadow_sim.wire_peers(hosts, 4, shadow_sim.random.Random(3),
                                          one_dial_per_pair=one_dial_per_pair)
            return [(node, by_addr[addr]) for node, addrs in dials.items() for addr in addrs]

        both = dial_pairs(False)
        once = dial_pairs(True)
        # Same undirected graph, and no pair dialed from both ends.
        self.assertEqual({frozenset(p) for p in both}, {frozenset(p) for p in once})
        self.assertEqual(len(once), len({frozenset(p) for p in once}))
        self.assertGreater(len(both), len(once))


class SeacastSettingsTests(unittest.TestCase):
    def test_seacast_mode_emits_its_mesh_and_each_hosts_uplink(self) -> None:
        node = nodes(1)[0]
        node.bandwidth_up = "1 Gbit"
        args = shadow_sim.build_args(node, {"sim": {"mode": "seacast", "seed": 42}}, [])
        self.assertIn("--mode seacast", args)
        # seacast-lite's F_LO 6 / D_OUT 8 / F_HI 12 unless set.
        self.assertIn("--seacast-mesh-n 8 --seacast-mesh-n-low 6 --seacast-mesh-n-high 12 "
                      "--seacast-mesh-outbound-min 3", args)
        self.assertIn("--uplink-bps 1000000000", args)
        node.bandwidth_up = "25 Mbit"
        args = shadow_sim.build_args(node, {"sim": {
            "mode": "seacast", "seed": 42, "seacast_mesh_n_low": 4}}, [])
        self.assertIn("--seacast-mesh-n-low 4", args)
        self.assertIn("--uplink-bps 25000000", args)

    def test_bandwidth_strings_and_the_payload_bound(self) -> None:
        self.assertEqual(shadow_sim.bandwidth_bps("50 Mbit"), 50_000_000)
        self.assertEqual(shadow_sim.bandwidth_bps("2.5 Gbit"), 2_500_000_000)
        with self.assertRaises(SystemExit):
            shadow_sim.bandwidth_bps("fast")
        with self.assertRaises(SystemExit):
            shadow_sim.build_args(nodes(1)[0], {"sim": {
                "mode": "seacast", "seed": 1, "payload_size_kib": 4096}}, [])


class ImportedNetworkTests(unittest.TestCase):
    """`[network].import_dir`: a network made by scripts/leansim_network.py."""

    HOSTS = [
        {"id": 0, "country": "germany", "supernode": False, "uplink_mbps": 50,
         "downlink_mbps": 100, "validators": 0, "dials": [1, 2]},
        {"id": 1, "country": "japan", "supernode": True, "uplink_mbps": 1000,
         "downlink_mbps": 1000, "validators": 30, "dials": [2]},
        {"id": 2, "country": "france", "supernode": False, "uplink_mbps": 50,
         "downlink_mbps": 100, "validators": 1, "dials": []},
    ]

    def write_network(self, root: Path, seed: int) -> Path:
        net = root / f"net-s{seed}"
        net.mkdir()
        (net / "network.json").write_text(shadow_sim.json.dumps(
            {"source": {"seed": seed}, "edges": 3, "hosts": self.HOSTS}))
        (net / "topology.gml").write_text("graph [\n]\n")
        return net

    def test_hosts_peers_and_gml_come_from_the_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_network(root, 42)
            out = root / "out"
            out.mkdir()
            cfg = {"sim": {"mode": "seacast", "seed": 42},
                   "network": {"import_dir": str(root / "net-s{seed}")}}
            with mock.patch.object(shadow_sim, "write_peers_json", return_value=None):
                n, meta = shadow_sim._generate_run(cfg, out, 42, "/bin/ec-sim")
            self.assertEqual(n, 3)
            self.assertEqual((out / "topology.gml").read_text(), "graph [\n]\n")
            yaml = (out / "shadow.yaml").read_text()
            # Host 0 dials hosts 1 and 2 once; host 2 dials nobody.
            node0 = yaml.split("  node000:")[1].split("  node001:")[0]
            self.assertIn("--peer /ip4/11.0.0.2/udp/9000/quic-v1 --peer /ip4/11.0.0.3/udp/9000/quic-v1", node0)
            node2 = yaml.split("  node002:")[1]
            self.assertNotIn("--peer", node2)
            self.assertIn('bandwidth_up: "1000 Mbit"', yaml.split("  node001:")[1])
            self.assertIn("--uplink-bps 1000000000", yaml.split("  node001:")[1])
            # Exactly one builder, and only a validator host can be it.
            self.assertEqual(yaml.count("--builder"), 1)
            self.assertNotIn("--builder", node0)
            self.assertIn(meta["builder"], ("node001", "node002"))
            bw = shadow_sim.json.loads((out / "bandwidths.json").read_text())
            self.assertTrue(bw["node001"]["supernode"])

    def test_the_builder_is_stake_weighted_and_seeded(self) -> None:
        picks = [shadow_sim.imported_builder(self.HOSTS, seed) for seed in range(400)]
        self.assertEqual(set(picks), {1, 2})
        # 30 validators against 1: host 1 is picked about 30 times as often.
        self.assertGreater(picks.count(1), 10 * picks.count(2))
        self.assertEqual(shadow_sim.imported_builder(self.HOSTS, 7),
                         shadow_sim.imported_builder(self.HOSTS, 7))

    def test_a_missing_import_is_an_error(self) -> None:
        with self.assertRaises(SystemExit):
            shadow_sim.imported_network_dir({"network": {"import_dir": "/nonexistent/{seed}"}}, 1)
        self.assertIsNone(shadow_sim.imported_network_dir({"network": {}}, 1))


class NetvizTraceFlagTests(unittest.TestCase):
    def test_export_requires_flag_and_preserves_trace_names_per_run(self) -> None:
        cases = [
            (False, 1, False), (True, 1, False),
            (False, 2, False), (True, 2, False),
            (True, 2, True),
        ]
        for enabled, runs, dry_run in cases:
            with self.subTest(enabled=enabled, runs=runs, dry_run=dry_run):
                with tempfile.TemporaryDirectory() as tmp:
                    output = Path(tmp) / "output"
                    output.mkdir()
                    existing = output / "ec-sim.netviz.ndjson"
                    existing.write_text("previous trace")
                    config = Path(tmp) / "sim.toml"
                    config.write_text(
                        f'[sim]\nmode = "gossipsub"\nseed = 42\nruns = {runs}\n'
                        f'[run]\nrunner = "docker"\n'
                        f'[docker]\nimage_name = "test-image"\n'
                        f'[output]\ndir = "{output}"\n'
                    )
                    exports = []

                    def record_export(command, **kwargs):
                        exports.append((command, kwargs))
                        Path(command[-1]).write_text("exported")

                    argv = ["shadow-sim.py", str(config)]
                    if enabled:
                        argv.append("--netviz-trace")
                    if dry_run:
                        argv.append("--dry-run")
                    with (mock.patch.object(sys, "argv", argv),
                          mock.patch.object(shadow_sim, "_generate_run", return_value=(0, {})) as generate,
                          mock.patch.object(shadow_sim, "image_exists", return_value=True),
                          mock.patch.object(shadow_sim, "docker_run_shadow") as run_shadow,
                          mock.patch.object(shadow_sim, "summarize"),
                          mock.patch.object(shadow_sim, "analyze_and_serve"),
                          mock.patch.object(shadow_sim.subprocess, "run", side_effect=record_export)):
                        shadow_sim.main()

                    self.assertEqual(generate.call_count, runs)
                    self.assertEqual(run_shadow.call_count, 0 if dry_run else runs)
                    expected = ([f"ec-sim-{i}.netviz.ndjson" for i in range(runs)]
                                if runs > 1 else ["ec-sim.netviz.ndjson"])
                    self.assertEqual([Path(cmd[-1]).name for cmd, _ in exports],
                                     expected if enabled and not dry_run else [])
                    for command, kwargs in exports:
                        self.assertEqual(command[:2], [sys.executable,
                                         str(shadow_sim.REPO_ROOT / "scripts" / "export_netviz.py")])
                        self.assertEqual(command[-2], str(output))
                        self.assertTrue(kwargs["check"])
                    if not enabled or dry_run:
                        self.assertEqual(existing.read_text(), "previous trace")


if __name__ == "__main__":
    unittest.main()
