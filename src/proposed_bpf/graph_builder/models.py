from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class TriggerContext:
    pod_name: str
    namespace: str = "default"
    local_score: float = 0.0
    binary: str = "unknown"
    exe_path: str = ""
    cwd: str = ""
    exe_inode: str = ""
    parent_exe: str = ""
    parent_exe_path: str = ""
    local_reason_tags: list[str] = field(default_factory=list)
    local_commands: list[str] = field(default_factory=list)
    file_target_templates: list[str] = field(default_factory=list)
    network_target_templates: list[str] = field(default_factory=list)
    container_id: str = ""
    node_name: str = ""
    timestamp: int = 0


@dataclass
class GraphNode:
    node_id: str
    kind: str
    label: str
    features: list[float]
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class GraphEdge:
    source: str
    target: str
    kind: str
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class GraphSnapshot:
    focus_node_id: str
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    metadata: dict[str, Any] = field(default_factory=dict)
