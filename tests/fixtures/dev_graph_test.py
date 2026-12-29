# SPDX-License-Identifier: AGPL-3.0-only
"""Negative controls for worktree source and index checks."""

import unittest
import dev


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.names = {"netune", "netune-io"}
        self.local = [dict(name=name, source=None,
                           manifest_path=str(dev.NETUNE / "crates" / name / "Cargo.toml"))
                      for name in sorted(self.names)]
        self.pinned = [dict(p, source=f"git+{dev.UPSTREAM}?tag=v1#" + "a" * 40)
                       for p in self.local]

    def test_coherent_sources(self):
        dev.verify(self.local, self.names, "v1", True)
        self.assertEqual(dev.verify(self.pinned, self.names, "v1", False), "a" * 40)

    def test_mixing_or_omitting_sources_is_rejected(self):
        for local in (True, False):
            packages = self.local if local else self.pinned
            for invalid in (packages[:1], packages + packages[:1],
                            [self.local[0], self.pinned[1]]):
                with self.assertRaises(ValueError):
                    dev.verify(invalid, self.names, "v1", local)

    def test_wrong_checkout_or_revision_is_rejected(self):
        self.local[0]["manifest_path"] = "/elsewhere/Cargo.toml"
        self.pinned[0]["source"] = self.pinned[0]["source"][:-1] + "b"
        with self.assertRaises(ValueError):
            dev.verify(self.local, self.names, "v1", True)
        with self.assertRaises(ValueError):
            dev.verify(self.pinned, self.names, "v1", False)

    def test_private_files_and_patched_lock_are_rejected(self):
        dev.check_index(["daer.example.toml"], False, ["Cargo.lock"])
        for name in ("daer.personal.toml", "persist.d/panel.sub", ".cargo/config.local.toml"):
            with self.assertRaises(ValueError):
                dev.check_index([name], False, [])
        with self.assertRaises(ValueError):
            dev.check_index([], True, ["Cargo.lock"])


if __name__ == "__main__":
    unittest.main()
