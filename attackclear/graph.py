"""The graph of a plan: steps, decisions and groups, and what comes before what.

Nothing depends on the order nodes and edges were added in. Every walk is a loop, not a recursion: a plan may hold
thousands of nodes. A cycle is reported with its nodes and rules, never broken.
"""

from .model import PlanConflict


class Graph:
    def __init__(self):
        self._after = {}        # node -> its direct successors
        self._before = {}       # node -> its direct predecessors
        self._why = {}          # (first, then) -> {(rule, kind, why)}

    def add(self, node):
        self._after.setdefault(node, set())
        self._before.setdefault(node, set())

    def edge(self, first, then, kind, rule, why):
        for node in (first, then):
            if node not in self._after:
                raise KeyError(node)
        if first == then:
            raise ValueError(f"an edge from {first} to itself ({rule})")
        self._after[first].add(then)
        self._before[then].add(first)
        self._why.setdefault((first, then), set()).add((rule, kind, why))

    def nodes(self):
        return sorted(self._after)

    def edges(self):
        return [{"from": first, "to": then, "kind": kind, "rule": rule, "why": why}
                for first, then in sorted(self._why) for rule, kind, why in sorted(self._why[(first, then)])]

    def before(self, node):
        return sorted(self._before[node])

    def after(self, node):
        return sorted(self._after[node])

    def _walk(self, node, links):
        seen, waiting = set(), [node]
        while waiting:
            for other in links[waiting.pop()]:
                if other not in seen:
                    seen.add(other)
                    waiting.append(other)
        return seen

    def ancestors(self, node):
        return self._walk(node, self._before) - {node}

    def descendants(self, node):
        return self._walk(node, self._after) - {node}

    def reaches(self, first, then):
        if then not in self._after:
            raise KeyError(then)
        return first != then and then in self._walk(first, self._after)

    def cycle(self):
        """One cycle as a node list starting at its smallest node, or None. Of several, the first found going through
        the nodes in order."""
        state = {}          # node -> 1 on the path, 2 done
        for root in sorted(self._after):
            if root in state:
                continue
            state[root] = 1
            path, waiting = [root], [iter(sorted(self._after[root]))]
            while waiting:
                node = next(waiting[-1], None)
                if node is None:
                    state[path.pop()] = 2
                    waiting.pop()
                elif state.get(node) == 1:
                    found = path[path.index(node):]
                    start = found.index(min(found))
                    return found[start:] + found[:start]
                elif node not in state:
                    state[node] = 1
                    path.append(node)
                    waiting.append(iter(sorted(self._after[node])))
        return None

    def conflict(self, cycle):
        pairs = zip(cycle, cycle[1:] + cycle[:1])
        rules = sorted({rule for pair in pairs for rule, _, _ in self._why[pair]})
        return PlanConflict(f"the rules order these steps in a circle: {', '.join(cycle[:20])}"
                            f"{' ...' if len(cycle) > 20 else ''}; by the rules {', '.join(rules)}")

    def order(self):
        """The nodes, each after all its predecessors. A cycle raises PlanConflict."""
        waiting = {node: len(found) for node, found in self._before.items()}
        ready = sorted((n for n, count in waiting.items() if not count), reverse=True)
        out = []
        while ready:
            node = ready.pop()
            out.append(node)
            for other in sorted(self._after[node], reverse=True):
                waiting[other] -= 1
                if not waiting[other]:
                    ready.append(other)
        if len(out) != len(waiting):
            raise self.conflict(self.cycle())
        return out

    def waves(self):
        """Each node's longest path from a node with nothing before it."""
        found = {}
        for node in self.order():
            found[node] = max((found[other] + 1 for other in self._before[node]), default=0)
        return {node: found[node] for node in sorted(found)}

    def barrier(self, members):
        """Whatever precedes one member from outside the group precedes all of them."""
        group = set(members)
        outside = {}        # predecessor -> the reasons it precedes any member
        for member in sorted(group):
            for first in self._before[member] - group:
                outside.setdefault(first, set()).update(self._why[(first, member)])
        for first in sorted(outside):
            for member in sorted(group):
                if member not in self._after[first]:
                    for rule, _, why in sorted(outside[first]):
                        self.edge(first, member, "group", rule, why)
