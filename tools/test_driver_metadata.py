# SPDX-License-Identifier: GPL-3.0-only
"""Any change to active dependency identity or an incomplete graph blocks review."""
from copy import deepcopy
import unittest

from driver_metadata import compare


def add_named_edges(packages, nodes):
    for package, node in zip(packages, nodes, strict=True):
        package["dependencies"] = [dict(name=name, rename=None) for name in node["dependencies"]]
        node["deps"] = [dict(name=name.replace("-", "_"), pkg=name)
                        for name in node["dependencies"]]


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.lock = [
            dict(name="driver", version="1", dependencies=["wdk", "protocol", "binding"]),
            dict(name="wdk", version="1", dependencies=["binding"]),
            dict(name="protocol", version="1"),
            dict(name="binding", version="2", source="git+fixture#abc",
                 dependencies=["target", "other"]),
            dict(name="target", version="1", source="registry+fixture"),
            dict(name="other", version="1", source="registry+fixture"),
        ]
        packages = [dict(id=p["name"], name=p["name"], source=p.get("source"),
                         version=p["version"], manifest_path="/stage/"+p["name"]+"/Cargo.toml")
                    for p in self.lock[:-1]]
        nodes = [dict(id=p["name"], dependencies=[name for name in p.get("dependencies", [])
                                                  if name != "other"]) for p in self.lock[:-1]]
        add_named_edges(packages, nodes)
        self.meta = dict(version=1, packages=packages, resolve=dict(root="driver", nodes=nodes))

    def test_conflicting_named_edges(self):
        for replacement in [None, [], [dict(pkg="wdk", name="wdk")] * 3,
                            [dict(pkg="target", name="binding")]]:
            doc = deepcopy(self.meta)
            doc["resolve"]["nodes"][0]["deps"] = replacement
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                compare(self.lock, doc)

    def test_declared_rename_only(self):
        self.meta["resolve"]["nodes"][0]["deps"][0]["name"] = "wdk_alias"
        with self.assertRaises(ValueError):
            compare(self.lock, self.meta)
        self.meta["packages"][0]["dependencies"][0]["rename"] = "wdk_alias"
        self.assertEqual(compare(self.lock, self.meta), (5, ["other"]))

    def test_swapped_aliases_preserve_ids_but_change_meaning(self):
        first, second, _ = self.meta["resolve"]["nodes"][0]["deps"]
        first["name"], second["name"] = second["name"], first["name"]
        with self.assertRaises(ValueError):
            compare(self.lock, self.meta)

    def test_filtered_target(self):
        self.assertEqual(compare(self.lock, self.meta), (5, ["other"]))

    def test_source_version_and_local_substitution(self):
        for index, field, value in [(3, "source", "registry+fixture"), (3, "version", "3"),
                                    (0, "source", "registry+fixture"),
                                    (1, "manifest_path", "/different/wdk/Cargo.toml")]:
            doc = deepcopy(self.meta)
            doc["packages"][index][field] = value
            with self.assertRaises(ValueError):
                compare(self.lock, doc)

    def test_graph_integrity(self):
        for index, edges in [(0, ["binding"]), (1, []), (1, ["protocol", "binding"]),
                             (3, ["missing"]), (3, []), (0, ["wdk", "wdk", "protocol", "binding"])]:
            doc = deepcopy(self.meta)
            doc["resolve"]["nodes"][index]["dependencies"] = edges
            with self.assertRaises(ValueError):
                compare(self.lock, doc)

    def test_ambiguous_or_unresolved(self):
        for nodes in [[], self.meta["resolve"]["nodes"][:-1], self.meta["resolve"]["nodes"] * 2]:
            with self.assertRaises(ValueError):
                compare(self.lock, self.meta | {"resolve": dict(root="driver", nodes=nodes)})
        with self.assertRaises(ValueError):
            compare(self.lock * 2, self.meta)


    def test_pinned_input_required(self):
        from driver_metadata import verify
        with self.assertRaisesRegex(ValueError, "unexpected driver lock"):
            verify(b"version = 4", self.meta)

    def test_real_metadata_structure(self):
        # If a private snapshot is available, exercise the exact 44-node shape.
        from pathlib import Path
        import tomllib
        from driver_metadata import verify
        path = Path(__file__).resolve().parents[1] / "third_party/portmaster/windows_kext/driver/Cargo.lock"
        if not path.is_file():
            self.skipTest("local starter snapshot required")
        data = path.read_bytes()
        rows = tomllib.loads(data.decode("utf8"))["package"]
        packages = [dict(id=p["name"], name=p["name"], version=p["version"], source=p.get("source"),
                         manifest_path="/stage/"+p["name"]+"/Cargo.toml") for p in rows]
        nodes = [dict(id=p["name"], dependencies=p.get("dependencies", [])) for p in rows]
        add_named_edges(packages, nodes)
        meta = dict(version=1, packages=packages, resolve=dict(root="driver", nodes=nodes))
        self.assertEqual(verify(data, meta), 44)
        meta["packages"] = [p for p in packages if p["name"] != "windows_i686_msvc"]
        meta["resolve"]["nodes"] = [n for n in nodes if n["id"] != "windows_i686_msvc"]
        for n in meta["resolve"]["nodes"]:
            n["dependencies"] = [x for x in n["dependencies"] if x != "windows_i686_msvc"]
            n["deps"] = [x for x in n["deps"] if x["pkg"] != "windows_i686_msvc"]
        with self.assertRaisesRegex(ValueError, "unfiltered"):
            verify(data, meta)


if __name__ == "__main__":
    unittest.main()
