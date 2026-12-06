#!/usr/bin/env python3
"""Offline regressions for discovery, admission and published resolver lists."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("catalog", Path(__file__).with_name("generate-dns-catalog.py"))
catalog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalog)


class CatalogTests(unittest.TestCase):
    known = "https://known.example/dns-query"
    new = "https://new.example/dns-query"
    retired = "https://old.example/dns-query"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.seed = self.directory / "seed.json"
        self.seed.write_text(json.dumps({"schema": 2, "providers": [{
            "id": "known", "name": "Known", "enabled": True, "endpoints": [
                {"url": self.known, "protocol": "doh", "status": "confirmed", "services": ["claude"]},
                {"url": self.retired, "protocol": "doh", "status": "retired"}]}]}))
        self.rfl = self.directory / "rfl.json"
        self.rfl.write_text(json.dumps([{"key": "other", "name": "Other", "doh_endpoints": {
            "new": self.new, "duplicate": self.known.replace(".example/", ".example:443/"),
            "excluded": self.retired}}]))
        self.mahiron = self.directory / "ai.json"
        self.mahiron.write_text(json.dumps({"schemaVersion": 1, "providers": [
            {"id": "other", "name": "Other", "doh": [self.new]},
            {"id": "malw", "name": "Malw", "doh": ["https://dns.malw.link/dns-query"]}]}))
        self.results = {self.known: True, self.new: True}

    def check(self, feeds=None):
        with patch.object(catalog, "probe", side_effect=lambda _, url: self.results[url]) as probe:
            catalog.generate(self.directory, self.seed, feeds)
            self.assertCountEqual([args.args[1] for args in probe.call_args_list], self.results)
        data = json.loads((self.directory / "providers.json").read_text())
        return {e["url"]: e for _, e in catalog.endpoints(data)}

    def test_discovery_recovery_and_last_good(self):
        feeds = {"mahiron": self.mahiron, "russiafancylists": self.rfl}
        self.assertNotIn(self.new, self.check(feeds))
        self.results[self.new] = False
        self.assertNotIn(self.new, self.check())
        self.results[self.new] = True
        self.assertNotIn(self.new, self.check())
        endpoints = self.check()
        self.assertEqual(endpoints[self.new]["status"], "experimental")
        self.assertNotIn("services", endpoints[self.new])
        self.assertEqual(endpoints[self.retired]["status"], "retired")
        self.results[self.known] = False
        self.assertEqual(self.check()[self.known]["status"], "confirmed")
        self.assertEqual(self.check()[self.known]["status"], "unavailable")
        self.assertNotIn(self.known, (self.directory / "all.txt").read_text())
        snapshot = {p: p.read_bytes() for p in self.directory.iterdir()}
        self.results[self.new] = False
        with self.assertRaisesRegex(RuntimeError, "No endpoint"):
            self.check()
        self.assertTrue(all(p.read_bytes() == content for p, content in snapshot.items()))
        self.results[self.known] = True
        self.assertEqual(self.check()[self.known]["status"], "confirmed")
        self.assertEqual(self.check()[self.new]["status"], "unavailable")
        self.results[self.new] = True
        self.assertEqual(self.check()[self.new]["status"], "experimental")
        snapshot = {p: p.read_bytes() for p in self.directory.iterdir()}
        catalog.generate(self.directory)
        self.assertTrue(all(p.read_bytes() == content for p, content in snapshot.items()))

    def test_invalid_feed_preserves_exports(self):
        self.check({"russiafancylists": self.rfl})
        snapshot = (self.directory / "status.json").read_bytes()
        self.mahiron.write_text('{"schemaVersion":2}')
        with self.assertRaises(ValueError):
            self.check({"mahiron": self.mahiron})
        self.assertEqual(snapshot, (self.directory / "status.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
