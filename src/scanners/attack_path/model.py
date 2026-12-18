"""
Resource graph: what exists, and evidence for how one thing leads to another.

Every relation says where it comes from and how sure it is:

- observed: AWS reports the relation itself, such as the role of an instance
- inferred: follows from several settings, such as "reachable from the internet"
- validated: the IAM policy simulator has confirmed it

No relation is a proof that an attack works. ``requires`` names what an attacker still
needs, such as a vulnerability in the service that listens on the port.
"""

import json
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from functools import partial
from typing import Any, Optional

INTERNET = "internet"

OBSERVED, INFERRED, VALIDATED = "observed", "inferred", "validated"


@dataclass
class Node:
    """A resource, an identity, or the pseudo nodes "internet" and "ADMIN"."""

    id: str
    kind: str
    name: str
    region: Optional[str] = None
    # True and False come from a tag. None: nobody has classified the data.
    sensitive: Optional[bool] = None
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Relation:
    """A directed relation with its evidence."""

    source: str
    target: str
    relation: str
    evidence_source: str
    collected_at: str
    confidence: float
    validation: str
    detail: str = ""
    requires: str = ""  # what an attacker needs in addition
    unknown: tuple[str, ...] = ()  # evidence that is missing


class ResourceGraph:
    """Nodes and relations, held in memory."""

    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.relations: dict[str, list[Relation]] = {}

    def add(self, node: Node) -> None:
        """Add or replace a node."""
        self.nodes[node.id] = node

    def relate(self, relation: Relation) -> None:
        """Add a relation. Both ends must exist."""
        if relation.source not in self.nodes or relation.target not in self.nodes:
            raise KeyError(f"Unknown node in relation {relation.source} -> {relation.target}")
        self.relations.setdefault(relation.source, []).append(relation)

    def reachable(self, start: str) -> dict[str, list[Relation]]:
        """
        Best path to every node that can be reached.

        A path is as sure as its least certain step. The surest path wins, then the
        shortest. A shortcut that depends on something unknown must not hide a chain
        that is certain.
        """
        best: dict[str, list[Relation]] = {start: []}
        for level in self._levels():
            paths: dict[str, list[Relation]] = {start: []}
            queue = deque([start])
            while queue:
                node = queue.popleft()
                for relation in self.relations.get(node, []):
                    if relation.confidence >= level and relation.target not in paths:
                        paths[relation.target] = [*paths[node], relation]
                        queue.append(relation.target)
            for node, path in paths.items():
                best.setdefault(node, path)
        del best[start]
        return best

    def paths_to(self, goal: str) -> dict[str, Callable[[], list[Relation]]]:
        """
        For every node that can reach the goal, a function that returns its best path.

        Searches backwards from the goal once, instead of forwards from every node.
        """
        incoming: dict[str, list[Relation]] = {}
        for group in self.relations.values():
            for relation in group:
                incoming.setdefault(relation.target, []).append(relation)
        result: dict[str, Callable[[], list[Relation]]] = {}
        for level in self._levels():
            following: dict[str, Relation] = {}
            queue = deque([goal])
            while queue:
                for relation in incoming.get(queue.popleft(), []):
                    source = relation.source
                    if relation.confidence >= level and source != goal and source not in following:
                        following[source] = relation
                        queue.append(source)
            for node in following:
                result.setdefault(node, partial(_follow, following, node, goal))
        return result

    def _levels(self) -> list[float]:
        return sorted({r.confidence for g in self.relations.values() for r in g}, reverse=True)

    def export(self, fmt: str) -> str:
        """Render as json or mmd (Mermaid)."""
        relations = [r for group in self.relations.values() for r in group]
        if fmt == "json":
            data = {
                "nodes": [asdict(n) for n in self.nodes.values()],
                "relations": [asdict(r) for r in relations],
            }
            return json.dumps(data, indent=2) + "\n"
        if fmt == "mmd":
            used = {r.source for r in relations} | {r.target for r in relations}
            ids = {n: f"n{i}" for i, n in enumerate(self.nodes) if n in used}
            lines = ["graph LR"]
            for key, short in ids.items():
                node = self.nodes[key]
                lines.append(f'  {short}["{_label(node.kind + ": " + node.name)}"]')
            for r in relations:
                arrow = "-->" if r.validation != INFERRED else "-.->"
                lines.append(f'  {ids[r.source]} {arrow}|"{_label(r.relation)}"| {ids[r.target]}')
            return "\n".join(lines) + "\n"
        raise ValueError(f"Unknown graph format: {fmt}")


def _label(text: str) -> str:
    return text.replace('"', "#quot;").replace("\n", " ")


def _follow(following: dict[str, Relation], node: str, goal: str) -> list[Relation]:
    path = []
    while node != goal:
        path.append(following[node])
        node = following[node].target
    return path
