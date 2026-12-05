import random
import unittest

from attackclear.graph import Graph
from attackclear.model import PlanConflict

DIAMOND = [("a", "b"), ("a", "c"), ("b", "d"), ("c", "d"), ("a", "d")]


def made(edges, nodes=(), seed=None):
    names = sorted({n for e in edges for n in e} | set(nodes))
    edges = list(edges)
    if seed is not None:
        random.Random(seed).shuffle(names)
        random.Random(seed).shuffle(edges)
    graph = Graph()
    for name in names:
        graph.add(name)
    for first, then in edges:
        graph.edge(first, then, "rule", f"R-{first}{then}", f"{first} before {then}")
    return graph


class Graphs(unittest.TestCase):
    def test_waves_and_neighbours_of_a_diamond(self):
        graph = made(DIAMOND, nodes=["e"])
        self.assertEqual(graph.waves(), {"a": 0, "b": 1, "c": 1, "d": 2, "e": 0})
        self.assertEqual(graph.nodes(), ["a", "b", "c", "d", "e"])
        self.assertEqual(graph.before("d"), ["a", "b", "c"])
        self.assertEqual(graph.ancestors("d"), {"a", "b", "c"})
        self.assertEqual(graph.ancestors("a"), set())
        self.assertIsNone(graph.cycle())

    def test_reaches(self):
        graph = made(DIAMOND)
        self.assertTrue(graph.reaches("a", "d"))
        self.assertFalse(graph.reaches("d", "a"))
        self.assertFalse(graph.reaches("b", "c"))
        self.assertFalse(graph.reaches("a", "a"))

    def test_edges(self):
        graph = made([("a", "b")])
        graph.edge("a", "b", "gate", "R99", "also")
        graph.edge("a", "b", "gate", "R99", "also")
        self.assertEqual(graph.edges(), [
            {"from": "a", "to": "b", "kind": "rule", "rule": "R-ab", "why": "a before b"},
            {"from": "a", "to": "b", "kind": "gate", "rule": "R99", "why": "also"}])
        for first, then, error in (("a", "z", KeyError), ("z", "a", KeyError), ("a", "a", ValueError)):
            with self.assertRaises(error):
                graph.edge(first, then, "rule", "R01", "x")

    def test_a_cycle_is_named_with_its_rules(self):
        graph = made([("y", "z"), ("z", "x"), ("x", "y"), ("w", "x"), ("z", "q")])
        self.assertEqual(graph.cycle(), ["x", "y", "z"])
        self.assertFalse(graph.reaches("x", "w"))
        with self.assertRaises(PlanConflict) as raised:
            graph.waves()
        for word in ("x", "y", "z", "R-xy", "R-yz", "R-zx"):
            self.assertIn(word, str(raised.exception))
        self.assertNotIn("R-wx", str(raised.exception))

    def test_barrier(self):
        graph = made([("p", "m"), ("q", "n"), ("m", "after")], nodes=["other"])
        graph.barrier(["n", "m"])
        for before in ("p", "q"):
            for member in ("m", "n"):
                self.assertTrue(graph.reaches(before, member), (before, member))
        self.assertFalse(graph.reaches("m", "n"))
        self.assertFalse(graph.reaches("other", "m"))
        self.assertEqual([e["kind"] for e in graph.edges() if (e["from"], e["to"]) == ("p", "n")], ["group"])

    def test_the_order_of_building_does_not_matter(self):
        def seen(graph):
            graph.barrier(["b", "c"])
            return graph.nodes(), graph.edges(), graph.waves(), graph.before("d"), graph.cycle()

        edges = [*DIAMOND, ("p", "b"), ("q", "c")]
        first = seen(made(edges))
        for seed in range(20):
            self.assertEqual(seen(made(edges, seed=seed)), first)

    def test_the_same_cycle_whatever_the_order(self):
        edges = [("c", "d"), ("d", "c"), ("a", "b"), ("b", "a"), ("e", "a")]
        for seed in range(20):
            self.assertEqual(made(edges, seed=seed).cycle(), ["a", "b"])

    def test_a_long_chain(self):
        names = [f"n{i:05}" for i in range(5000)]
        graph = made(list(zip(names, names[1:])))
        self.assertEqual(graph.waves()[names[-1]], 4999)
        self.assertEqual(len(graph.ancestors(names[-1])), 4999)
        self.assertTrue(graph.reaches(names[0], names[-1]))
        self.assertIsNone(graph.cycle())
        graph.edge(names[-1], names[0], "rule", "R01", "back")
        self.assertEqual(len(graph.cycle()), 5000)


if __name__ == "__main__":
    unittest.main()
