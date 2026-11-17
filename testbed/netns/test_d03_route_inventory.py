"""D03 roster input controls. Linux cgroup and peer claims need a native run."""

import copy
import unittest

import d03_route_inventory as inventory
from owned_node import Refusal, layout
import owned_topology_native as topology


RUN = "11" * 16
BOOT = "4a5e0000-0000-4000-8000-000000000002"


def snapshot():
    rows = []
    for index, name in enumerate(topology.node_ids("a"), 1):
        child = f"{index:032x}"
        fields = layout(child)
        rows.append({"node_id": name, "lifecycle": {
            "run_id": child, "boot_id": BOOT, "state": "RUNNING", "layout": fields,
            "resources": {"cgroup": {"device": 22, "inode": 800 + index}},
            "process": {"pid": 700 + index, "start_ticks": 80,
                        "cgroup": "0::/" + fields["cgroup"].split("/")[-1]},
        }})
    return {"schema": topology.SCHEMA, "status": "RUNNING", "run": RUN,
            "shard": "a", "boot_id": BOOT, "nodes": rows}


class InventoryTests(unittest.TestCase):
    def test_roster_preserves_exact_owned_identities(self):
        result = inventory.collect_roster(snapshot(), RUN, "a", BOOT)
        self.assertEqual([row["node_id"] for row in result], list(range(1, 6)))
        self.assertEqual([row["cgroup_id"] for row in result], list(range(801, 806)))
        self.assertEqual(result[0]["relative_cgroup_path"], layout(f"{1:032x}")["cgroup"].split("/")[-1])

    def test_other_boot_and_partial_placement_refuse(self):
        wrong_boot = "4a5e0000-0000-4000-8000-000000000003"
        with self.assertRaisesRegex(Refusal, "active topology"):
            inventory.collect_roster(snapshot(), RUN, "a", wrong_boot)
        data = snapshot()
        data["nodes"].pop()
        with self.assertRaisesRegex(Refusal, "placement"):
            inventory.collect_roster(data, RUN, "a", BOOT)

    def test_duplicate_cgroup_and_foreign_keeper_refuse(self):
        original = snapshot()
        data = copy.deepcopy(original)
        data["nodes"][0]["lifecycle"]["resources"]["cgroup"]["inode"] = 802
        with self.assertRaisesRegex(Refusal, "Ambiguous"):
            inventory.collect_roster(data, RUN, "a", BOOT)
        data = copy.deepcopy(original)
        data["nodes"][0]["lifecycle"]["process"]["cgroup"] = "0::/foreign"
        with self.assertRaisesRegex(Refusal, "keeper"):
            inventory.collect_roster(data, RUN, "a", BOOT)


if __name__ == "__main__":
    unittest.main()
