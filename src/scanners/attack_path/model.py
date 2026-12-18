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
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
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

    def reachable(self, start: str, stop: Iterable[str] = ()) -> dict[str, list[Relation]]:
        """
        Best path to every node that can be reached.

        Fewer steps win; among paths of the same length, the one with more confidence.
        ``stop`` names nodes that are reached but not left again.
        """
        ends = set(stop)
        best: dict[str, list[Relation]] = {start: []}
        queue = deque([start])
        while queue:
            node = queue.popleft()
            if node in ends:
                continue
            for relation in sorted(
                self.relations.get(node, []), key=lambda r: (-r.confidence, r.target)
            ):
                if relation.target not in best:
                    best[relation.target] = [*best[node], relation]
                    queue.append(relation.target)
        del best[start]
        return best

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
