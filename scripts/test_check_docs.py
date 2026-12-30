"""Run with the same locked CLI as the documentation checks."""
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

import check_docs as docs


class LinkTests(unittest.TestCase):
    def test_published_guide_bookmarks(self):
        # A shallow CI checkout has no previous tree to compare against.
        files = docs.documents()
        snapshot = "fixtures/contracts/guide-links.txt"
        bookmarks = (docs.ROOT / snapshot).read_text(encoding="utf-8").splitlines()
        # Resolve the original GitHub blob/master paths in this checkout.
        fragments = {path: docs.anchors(lines) for path, lines in files.items()}
        for line, target in enumerate(bookmarks, 1):
            path, anchor = target.split("#", 1)
            self.assertIn(anchor, fragments.get(path, set()), f"{snapshot}:{line}: {target}")

    def test_working_tree_honors_git_ignores_and_unstaged_changes(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            with patch.object(docs, "ROOT", root):
                docs.run("git", "init", "-q")
                (root / ".gitignore").write_text("target/\n")
                (root / "old.md").touch()
                docs.run("git", "add", "old.md")
                (root / "old.md").unlink()
                (root / "new.md").write_text("[old](old.md)\n")
                (root / "target").mkdir()
                (root / "target/generated.md").write_text("[ignore](absent.md)\n")
                files = docs.documents()
                self.assertEqual(list(files), ["new.md"])
                _, errors = docs.check_links(root, files)
                self.assertEqual(len(errors), 1)
                self.assertIn("new.md:1:", errors[0])

    def test_links_anchors_and_ignored_examples(self):
        files = {
            "README.md": [
                "[local](#go)",
                "# Go",
                "[second](guide%20one.md#query-fields-1)",
                "[bad anchor](guide%20one.md#gone)",
                "![picture](absent.png)",
                "[shortcut]: guide%20one.md#query-fields",
                "`[inline](ignore)`",
                "```sh",
                "[sample](ignore)",
                "```",
                "[outside](https://example.com/)",
                "[escape](../README.md)",
            ],
            "guide one.md": ["# Query `fields`", "# Query `fields`"],
        }
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            for name in files:
                (root / name).touch()
            count, errors = docs.check_links(root, files)
        self.assertEqual(count, 6)
        self.assertEqual([e.split(": ")[0] for e in errors],
                         ["README.md:4", "README.md:5", "README.md:12"])


class ExampleTests(unittest.TestCase):
    def test_raw_pointer_example_must_include_both_frames(self):
        lines = ["```sh docs-check",
                 "fireshark summary fixtures/smoke/icmp-details.pcap "
                 "-f 'tcp.urgent_pointer.raw == 5' --json",
                 "```"]
        with patch("check_docs.run", return_value='{"index":23}'):
            _, errors = docs.check_examples({docs.FILTERS: lines})
        self.assertIn(f"{docs.FILTERS}:2: expected tcp.urgent_pointer.raw == 5 on frames [23, 24]",
                      errors)

    def test_ipv6_prefix_excludes_the_ipv4_frames(self):
        lines = ["```sh docs-check",
                 "fireshark summary fixtures/smoke/icmp-details.pcap -f 'host 2001:db8::/32' --json",
                 "```"]
        with patch("check_docs.run", return_value='{"index":1}\n{"index":10}'):
            _, errors = docs.check_examples({docs.FILTERS: lines})
        self.assertIn("expected host 2001:db8::/32 on frames", "\n".join(errors))

    def test_port_inequality_excludes_the_other_endpoint_and_missing_layer(self):
        lines = ["```sh docs-check",
                 "fireshark summary fixtures/smoke/icmp-details.pcap -f 'tcp.port != 23' --json",
                 "```"]
        with patch("check_docs.run", return_value='{"index":1}\n{"index":23}'):
            _, errors = docs.check_examples({docs.FILTERS: lines})
        self.assertIn(f"{docs.FILTERS}:2: expected tcp.port != 23 on frames []", errors)

    def test_tutorial_must_isolate_the_observed_reset(self):
        lines = ["```sh docs-check",
                 "fireshark history fixtures/smoke/apple-history.pcapng --json",
                 "```"]
        _, errors = docs.check_examples({docs.TUTORIAL: lines})
        self.assertIn(f"{docs.TUTORIAL}:2: expected the Trace reset", "\n".join(errors))

    def errors(self, command):
        lines = ["```sh docs-check", command, "```"]
        _, errors = docs.check_examples({docs.DEVELOPER: lines})
        return "\n".join(errors)

    def test_unknown_field_is_rejected_by_real_filter_compiler(self):
        errors = self.errors("fireshark summary fixtures/smoke/dns-records.pcap -f dns.answr")
        self.assertIn(f"{docs.DEVELOPER}:2: error: filter error: unknown field 'dns.answr'", errors)

    def test_a_type_error_must_not_look_like_a_successful_empty_result(self):
        command = "fireshark summary fixtures/smoke/dns-records.pcap -f 'dns.qtype == \"A\"' --json"
        self.assertNotIn("typed comparison", self.errors(command))
        with patch("check_docs.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = ""
            self.assertIn("expected exit 1 and diagnostic", self.errors(command))

    def test_real_cli_rejects_a_flag_for_another_command(self):
        errors = self.errors("fireshark summary fixtures/smoke/dns-records.pcap --failures")
        self.assertIn(f"{docs.DEVELOPER}:2: error: unexpected argument '--failures'", errors)

    def test_wrong_result_and_deleted_example(self):
        errors = self.errors("fireshark summary fixtures/smoke/dns-records.pcap "
                             "-f 'dns.answer and dns.qtype == 999' --json")
        self.assertIn(f"{docs.DEVELOPER}:2: expected only DNS frame 1", errors)
        _, errors = docs.check_examples({docs.DEVELOPER: []})
        self.assertTrue(any("missing" in e and "dns.answer" in e for e in errors))

    @patch("check_docs.run")
    def test_only_approved_read_only_invocations_reach_the_cli(self, run):
        for command in [
            "fireshark summary fixtures/smoke/quic.pcapng --backend tshark",
            "fireshark summary fixtures/smoke/quic.pcapng && echo unexpected",
            "fireshark monitor start en0",
            "fireshark case export fixtures/smoke/quic.pcapng out.json",
            "fireshark summary /private/input.pcap",
            "cargo run -p other -- summary fixtures/smoke/quic.pcapng",
        ]:
            with self.subTest(command=command):
                self.assertIn(f"{docs.DEVELOPER}:2:", self.errors(command))
        run.assert_not_called()


class InventoryTests(unittest.TestCase):
    def test_catalog_tables_detect_semantic_drift_without_renaming_fields(self):
        catalog = json.loads(docs.run(docs.CLI, "fields", "--json"))
        lines = docs.documents()[docs.FILTERS]
        docs.sync_filter_tables(lines, catalog, write=True)
        self.assertEqual(docs.sync_filter_tables(lines, catalog), [])
        catalog["protocols"][0]["aliases"].append("stale")
        for field in catalog["fields"]:
            if field["value_type"] == "integer":
                field["operators"].remove("&")
            if field["name"] == "tcp.urgent_pointer":
                field["presence"] = "layer"
            if field["name"] == "tcp.port":
                field["multiplicity"] = "single"
        errors = "\n".join(docs.sync_filter_tables(lines, catalog))
        for table in ["fields", "protocols", "operators"]:
            self.assertIn(f"stale {table} table", errors)
        with self.assertRaises(ValueError):
            docs.sync_filter_tables([], catalog, write=True)

    def test_stale_names_counts_and_dependency_edges(self):
        files = {
            docs.PARITY: ["### CLI (9 commands)", "| `wrong` | Text |",
                          "### MCP (1 tools)", "| Family | `open_capture` |"],
            docs.FILTERS: ["### Supported Fields", "| `dns.id` | integer |"],
            "crates/README.md": ["| cli | None |"],
            "fuzz/README.md": ["- `fuzz_targets/missing.rs`"],
        }
        inventory = {"commands": ["summary"], "tools": ["open_capture"],
                     "fields": ["dns.id", "dns.answer"], "crates": {"cli": ["backend"]},
                     "fuzz targets": ["fuzz_decode_packet"]}
        errors = "\n".join(docs.check_inventory(files, inventory))
        for expected in [f"{docs.PARITY}:1: expected", f"{docs.PARITY}:2: unknown",
                         f"{docs.FILTERS}:1: missing fields entry dns.answer",
                         "crates/README.md:1: cli dependencies", "fuzz/README.md:1: missing"]:
            self.assertIn(expected, errors)


if __name__ == "__main__":
    unittest.main()
