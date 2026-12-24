# SPDX-License-Identifier: AGPL-3.0-only
"""Negative controls for the privileged tests. No network or secrets required."""

import unittest

from delivery import proof
from soak import busy, check


class Acceptance(unittest.TestCase):
    def test_drain_requires_all_workers_and_sessions_idle(self):
        idle = dict.fromkeys(("tcp", "udp", "udp_workers", "dns_workers"), 0)
        self.assertFalse(busy(idle))
        for field in idle:
            self.assertTrue(busy({**idle, field: 1}), field)

    def test_http_success_must_belong_to_one_proxy_flow(self):
        endpoints = ("192.0.2.1:1234", "192.0.2.2:8080")
        decision = {
            "event": "flow.decided",
            "flow_id": "f1",
            "source": endpoints[0],
            "destination": endpoints[1],
            "outbound": "proxy",
        }
        node = {"event": "flow.node_selected", "flow_id": "f1", "node": "lab"}
        close = {
            "event": "flow.closed",
            "flow_id": "f1",
            "outcome": "clean",
            "destination": endpoints[1],
            "to_client": 1,
            "to_upstream": 1,
        }
        events = [decision, node, close]
        self.assertTrue(proof(events, endpoints, "lab"))
        self.assertFalse(proof(events, endpoints, "wrong"))
        self.assertFalse(proof(events[:-1], endpoints, "lab"))
        self.assertFalse(proof(events + [decision], endpoints, "lab"))
        for key, value in [
            ("flow_id", "f2"),
            ("to_client", 0),
            ("outcome", "reset"),
            ("destination", "192.0.2.2:8081"),
        ]:
            self.assertFalse(
                proof([decision, node, dict(close, **{key: value})], endpoints, "lab")
            )
        unrelated = [dict(decision, source="192.0.2.1:9999"), node, close]
        self.assertFalse(
            proof(
                unrelated + [dict(decision, flow_id="direct", outbound="direct")],
                endpoints,
                "lab",
            )
        )

    def test_stable_rss_cannot_hide_leaks_or_restart(self):
        baseline = {
            "run": 1,
            "maps": [1, 2],
            "rss_kib": 80,
            "fds": 20,
            "errors": 0,
            "map_errors": 0,
        }
        check(baseline, baseline, 100, 30)
        for key, value in {
            "run": 2,
            "maps": [1, 3],
            "rss_kib": 101,
            "fds": 31,
            "errors": 1,
            "map_errors": 1,
        }.items():
            with self.assertRaises(RuntimeError):
                check(baseline, dict(baseline, **{key: value}), 100, 30)


if __name__ == "__main__":
    unittest.main()
