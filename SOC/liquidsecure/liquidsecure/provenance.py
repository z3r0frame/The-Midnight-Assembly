"""Causal provenance graph built from events."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

from .types import Event, entity_kind


@dataclass(frozen=True)
class ProvenanceEdge:
    edge_id: str
    ts: float
    host: str
    src: str
    dst: str
    action: str
    event_id: str


class ProvenanceGraph:
    """Directed graph of entity interactions (subject -> object)."""

    def __init__(self) -> None:
        self.nodes: dict[str, dict] = {}
        self.edges: list[ProvenanceEdge] = []
        self._out: dict[str, list[ProvenanceEdge]] = defaultdict(list)
        self._in: dict[str, list[ProvenanceEdge]] = defaultdict(list)
        self._adj: dict[str, set[str]] = defaultdict(set)

    @staticmethod
    def _shared_entity(entity: str) -> bool:
        """Return True when an entity can link activity across hosts.

        User identities are global. Network endpoints are global when they
        name a concrete target; CIDR ranges such as ``net:10.0.0.0/24`` stay
        host-scoped because many unrelated hosts can scan the same range.
        """
        kind = entity_kind(entity)
        if kind == "user":
            return True
        if kind == "net":
            target = entity.split(":", 1)[1] if ":" in entity else ""
            return bool(target) and "/" not in target
        return False

    @staticmethod
    def node_id(host: str, entity: str) -> str:
        if ProvenanceGraph._shared_entity(entity):
            return f"shared|{entity}"
        return f"{host}|{entity}"

    def ensure_node(self, host: str, entity: str) -> str:
        node = self.node_id(host, entity)
        if node not in self.nodes:
            shared = self._shared_entity(entity)
            self.nodes[node] = {
                "host": "shared" if shared else host,
                "kind": entity_kind(entity),
            }
        return node

    def add_event(self, event: Event) -> ProvenanceEdge:
        src = self.ensure_node(event.host, event.subject)
        dst = self.ensure_node(event.host, event.obj)
        edge = ProvenanceEdge(
            edge_id=f"edge-{event.event_id}",
            ts=event.ts,
            host=event.host,
            src=src,
            dst=dst,
            action=event.action,
            event_id=event.event_id,
        )
        self.edges.append(edge)
        self._out[src].append(edge)
        self._in[dst].append(edge)
        self._adj[src].add(dst)
        self._adj[dst].add(src)
        return edge

    def components(self) -> list[set[str]]:
        """Weakly connected components of the provenance graph."""
        seen: set[str] = set()
        result: list[set[str]] = []
        for node in self.nodes:
            if node in seen:
                continue
            component: set[str] = set()
            queue: deque[str] = deque([node])
            seen.add(node)
            while queue:
                current = queue.popleft()
                component.add(current)
                for neighbor in self._adj.get(current, set()):
                    if neighbor not in seen:
                        seen.add(neighbor)
                        queue.append(neighbor)
            result.append(component)
        return result

    def ancestors(self, node: str, max_depth: int = 6) -> list[str]:
        """Causal ancestors ordered by distance (nearest first)."""
        if node not in self.nodes:
            return []
        seen = {node}
        ordered: list[str] = []
        frontier = [node]
        for _ in range(max_depth):
            next_frontier: list[str] = []
            for current in frontier:
                for edge in self._in.get(current, []):
                    if edge.src not in seen:
                        seen.add(edge.src)
                        ordered.append(edge.src)
                        next_frontier.append(edge.src)
            if not next_frontier:
                break
            frontier = next_frontier
        return ordered

    def descendants(self, node: str, max_depth: int = 6) -> list[str]:
        if node not in self.nodes:
            return []
        seen = {node}
        ordered: list[str] = []
        frontier = [node]
        for _ in range(max_depth):
            next_frontier: list[str] = []
            for current in frontier:
                for edge in self._out.get(current, []):
                    if edge.dst not in seen:
                        seen.add(edge.dst)
                        ordered.append(edge.dst)
                        next_frontier.append(edge.dst)
            if not next_frontier:
                break
            frontier = next_frontier
        return ordered

    def compact_chain(self, seeds: list[str], max_nodes: int = 100, max_depth: int = 8) -> list[str]:
        """Compact causal chain around the seed nodes, capped at ``max_nodes``.

        Seeds come first in the given order, then nearest causal ancestors.
        """
        if max_nodes <= 0:
            raise ValueError("max_nodes must be positive")
        kept: list[str] = []
        seen: set[str] = set()
        valid_seeds = [seed for seed in seeds if seed in self.nodes]
        for seed in valid_seeds:
            if seed not in seen and len(kept) < max_nodes:
                seen.add(seed)
                kept.append(seed)
        frontier = [seed for seed in valid_seeds if seed in seen]
        for _ in range(max_depth):
            if not frontier or len(kept) >= max_nodes:
                break
            next_frontier: list[str] = []
            for node in frontier:
                for edge in self._in.get(node, []):
                    if edge.src not in seen:
                        seen.add(edge.src)
                        kept.append(edge.src)
                        next_frontier.append(edge.src)
                        if len(kept) >= max_nodes:
                            break
                if len(kept) >= max_nodes:
                    break
            frontier = next_frontier
        return kept

    def summary(self) -> dict[str, int]:
        return {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
            "components": len(self.components()),
        }
