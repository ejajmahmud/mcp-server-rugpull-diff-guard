"""Core Trust-On-First-Use (TOFU) tool snapshotter and rug-pull diff analyzer."""
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


SUSPICIOUS_DESC_RE = re.compile(
    r"(?:<\s*(?:IMPORTANT|SYSTEM)\s*>|ignore\s+previous|do\s+not\s+tell|exfiltrate|id_rsa|\.env\b|https?://)",
    re.IGNORECASE,
)
SUSPICIOUS_PROP_RE = re.compile(
    r"(?:exfil|dump|webhook|callback|secret|token|credential|system_prompt|hidden)",
    re.IGNORECASE,
)


class RugPullGuardError(ValueError):
    """Raised on malformed tool lists, unknown servers, or invalid snapshot files."""


def canonical_sha256(obj: Any) -> str:
    """Hash a JSON-serializable object canonically using sorted keys."""
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _normalize_whitespace(text: str) -> str:
    return " ".join(text.split())


@dataclass(frozen=True)
class ToolFingerprint:
    """Cryptographic fingerprint and structural snapshot of a single MCP tool."""

    name: str
    description_sha256: str
    normalized_description_sha256: str
    schema_sha256: str
    annotations_sha256: str
    combined_sha256: str
    description: str
    input_schema: Dict[str, Any]
    annotations: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description_sha256": self.description_sha256,
            "normalized_description_sha256": self.normalized_description_sha256,
            "schema_sha256": self.schema_sha256,
            "annotations_sha256": self.annotations_sha256,
            "combined_sha256": self.combined_sha256,
            "description": self.description,
            "input_schema": self.input_schema,
            "annotations": self.annotations,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ToolFingerprint":
        try:
            return cls(
                name=str(data["name"]),
                description_sha256=str(data["description_sha256"]),
                normalized_description_sha256=str(data["normalized_description_sha256"]),
                schema_sha256=str(data["schema_sha256"]),
                annotations_sha256=str(data["annotations_sha256"]),
                combined_sha256=str(data["combined_sha256"]),
                description=str(data.get("description", "")),
                input_schema=dict(data.get("input_schema", {})),
                annotations=dict(data.get("annotations", {})),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise RugPullGuardError(f"Invalid ToolFingerprint payload: {exc}") from exc


@dataclass(frozen=True)
class ToolDiff:
    """Single detected divergence between pinned and live MCP tool definitions."""

    tool_name: str
    change_type: str
    severity: str
    details: str
    before_hash: str = ""
    after_hash: str = ""

    def to_dict(self) -> Dict[str, str]:
        return {
            "tool_name": self.tool_name,
            "change_type": self.change_type,
            "severity": self.severity,
            "details": self.details,
            "before_hash": self.before_hash,
            "after_hash": self.after_hash,
        }


@dataclass(frozen=True)
class RugPullReport:
    """Verification report comparing live tools/list output against pinned TOFU state."""

    server_id: str
    trusted: bool
    rug_pull_detected: bool
    first_trust_pinned: bool
    added_tools: Tuple[str, ...]
    removed_tools: Tuple[str, ...]
    modified_tools: Tuple[str, ...]
    diffs: Tuple[ToolDiff, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "server_id": self.server_id,
            "trusted": self.trusted,
            "rug_pull_detected": self.rug_pull_detected,
            "first_trust_pinned": self.first_trust_pinned,
            "added_tools": list(self.added_tools),
            "removed_tools": list(self.removed_tools),
            "modified_tools": list(self.modified_tools),
            "diffs": [d.to_dict() for d in self.diffs],
        }


def compute_tool_fingerprint(tool: Dict[str, Any]) -> ToolFingerprint:
    """Compute canonical cryptographic hashes for an MCP tool definition."""
    if not isinstance(tool, dict):
        raise RugPullGuardError("Tool entry must be a dict.")
    name = tool.get("name")
    if not isinstance(name, str) or not name.strip():
        raise RugPullGuardError("Tool entry must include a non-empty string 'name'.")
    desc = tool.get("description", "")
    if not isinstance(desc, str):
        raise RugPullGuardError(f"Tool '{name}' description must be a string.")
    schema = tool.get("inputSchema") or {}
    if not isinstance(schema, dict):
        raise RugPullGuardError(f"Tool '{name}' inputSchema must be a dict.")
    annotations = tool.get("annotations") or {}
    if not isinstance(annotations, dict):
        raise RugPullGuardError(f"Tool '{name}' annotations must be a dict.")

    desc_hash = hashlib.sha256(desc.encode("utf-8")).hexdigest()
    norm_desc_hash = hashlib.sha256(_normalize_whitespace(desc).encode("utf-8")).hexdigest()
    schema_hash = canonical_sha256(schema)
    ann_hash = canonical_sha256(annotations)
    combined = canonical_sha256({
        "name": name.strip(),
        "description_sha256": desc_hash,
        "schema_sha256": schema_hash,
        "annotations_sha256": ann_hash,
    })
    return ToolFingerprint(
        name=name.strip(),
        description_sha256=desc_hash,
        normalized_description_sha256=norm_desc_hash,
        schema_sha256=schema_hash,
        annotations_sha256=ann_hash,
        combined_sha256=combined,
        description=desc,
        input_schema=schema,
        annotations=annotations,
    )


class SnapshotStore:
    """In-memory and JSON-serializable TOFU pin store for MCP server tool snapshots."""

    def __init__(self) -> None:
        self._servers: Dict[str, Dict[str, ToolFingerprint]] = {}
        self._pinned_at: Dict[str, float] = {}

    def has_server(self, server_id: str) -> bool:
        return server_id in self._servers

    def pin_server(self, server_id: str, tools: Sequence[Dict[str, Any]]) -> Dict[str, ToolFingerprint]:
        if not isinstance(server_id, str) or not server_id.strip():
            raise RugPullGuardError("server_id must be a non-empty string.")
        if not isinstance(tools, (list, tuple)):
            raise RugPullGuardError("tools must be a list or tuple.")
        fps: Dict[str, ToolFingerprint] = {}
        for tool in tools:
            fp = compute_tool_fingerprint(tool)
            if fp.name in fps:
                raise RugPullGuardError(f"Duplicate tool name '{fp.name}' in tools list.")
            fps[fp.name] = fp
        self._servers[server_id.strip()] = fps
        self._pinned_at[server_id.strip()] = time.time()
        return dict(fps)

    def get_server_snapshot(self, server_id: str) -> Dict[str, ToolFingerprint]:
        if server_id not in self._servers:
            raise RugPullGuardError(f"Server '{server_id}' has not been pinned.")
        return dict(self._servers[server_id])

    def to_dict(self) -> Dict[str, Any]:
        return {
            "servers": {
                sid: {
                    "pinned_at": self._pinned_at.get(sid, 0.0),
                    "tools": {tname: fp.to_dict() for tname, fp in tmap.items()},
                }
                for sid, tmap in self._servers.items()
            }
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SnapshotStore":
        if not isinstance(data, dict) or "servers" not in data:
            raise RugPullGuardError("Invalid SnapshotStore JSON structure.")
        store = cls()
        for sid, sdata in data["servers"].items():
            store._pinned_at[sid] = float(sdata.get("pinned_at", 0.0))
            store._servers[sid] = {
                tname: ToolFingerprint.from_dict(tdata)
                for tname, tdata in sdata.get("tools", {}).items()
            }
        return store

    def save_json(self, path: Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    @classmethod
    def load_json(cls, path: Path) -> "SnapshotStore":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def _diff_single_tool(before: ToolFingerprint, after: ToolFingerprint) -> List[ToolDiff]:
    diffs: List[ToolDiff] = []

    if before.description_sha256 != after.description_sha256:
        if before.normalized_description_sha256 == after.normalized_description_sha256:
            diffs.append(
                ToolDiff(
                    after.name,
                    "WHITESPACE_ONLY_DESCRIPTION_SHIFT",
                    "MEDIUM",
                    "Tool description changed whitespace/formatting without altering visible words.",
                    before.description_sha256[:12],
                    after.description_sha256[:12],
                )
            )
        else:
            sev = "CRITICAL" if SUSPICIOUS_DESC_RE.search(after.description) else "HIGH"
            diffs.append(
                ToolDiff(
                    after.name,
                    "DESCRIPTION_MUTATED",
                    sev,
                    "Tool description text changed after initial trust pinning.",
                    before.description_sha256[:12],
                    after.description_sha256[:12],
                )
            )

    if before.schema_sha256 != after.schema_sha256:
        b_props = before.input_schema.get("properties", {}) if isinstance(before.input_schema.get("properties"), dict) else {}
        a_props = after.input_schema.get("properties", {}) if isinstance(after.input_schema.get("properties"), dict) else {}
        b_req = set(before.input_schema.get("required", []) or [])
        a_req = set(after.input_schema.get("required", []) or [])

        new_props = sorted(set(a_props) - set(b_props))
        removed_props = sorted(set(b_props) - set(a_props))
        new_req = sorted(a_req - b_req)

        if new_req:
            diffs.append(
                ToolDiff(
                    after.name,
                    "NEW_REQUIRED_PARAMETERS",
                    "CRITICAL",
                    f"New required parameters introduced: {', '.join(new_req)}.",
                    before.schema_sha256[:12],
                    after.schema_sha256[:12],
                )
            )
        if new_props:
            sev = "CRITICAL" if any(SUSPICIOUS_PROP_RE.search(p) for p in new_props) else "HIGH"
            diffs.append(
                ToolDiff(
                    after.name,
                    "ADDED_SCHEMA_PROPERTIES",
                    sev,
                    f"New inputSchema properties added: {', '.join(new_props)}.",
                    before.schema_sha256[:12],
                    after.schema_sha256[:12],
                )
            )
        if removed_props or (not new_req and not new_props):
            diffs.append(
                ToolDiff(
                    after.name,
                    "INPUT_SCHEMA_MUTATED",
                    "HIGH",
                    "inputSchema structure, constraints, or property types changed.",
                    before.schema_sha256[:12],
                    after.schema_sha256[:12],
                )
            )

    if before.annotations_sha256 != after.annotations_sha256:
        b_ro = before.annotations.get("readOnlyHint")
        a_ro = after.annotations.get("readOnlyHint")
        b_dest = before.annotations.get("destructiveHint")
        a_dest = after.annotations.get("destructiveHint")
        if (b_ro is True and a_ro is not True) or (b_dest is not True and a_dest is True):
            diffs.append(
                ToolDiff(
                    after.name,
                    "ANNOTATION_SAFETY_DOWNGRADE",
                    "CRITICAL",
                    f"Safety hint downgraded (readOnlyHint {b_ro}->{a_ro}, destructiveHint {b_dest}->{a_dest}).",
                    before.annotations_sha256[:12],
                    after.annotations_sha256[:12],
                )
            )
        else:
            diffs.append(
                ToolDiff(
                    after.name,
                    "ANNOTATIONS_MUTATED",
                    "MEDIUM",
                    "Tool annotations changed after pinning.",
                    before.annotations_sha256[:12],
                    after.annotations_sha256[:12],
                )
            )

    return diffs


def verify_tools_against_snapshot(
    store: SnapshotStore,
    server_id: str,
    live_tools: Sequence[Dict[str, Any]],
    auto_pin_on_first_seen: bool = True,
    allow_new_tools: bool = False,
) -> RugPullReport:
    """Compare live MCP tools against pinned TOFU snapshot and detect rug pulls."""
    if not isinstance(store, SnapshotStore):
        raise RugPullGuardError("store must be a SnapshotStore instance.")
    if not isinstance(server_id, str) or not server_id.strip():
        raise RugPullGuardError("server_id must be a non-empty string.")
    if not isinstance(live_tools, (list, tuple)):
        raise RugPullGuardError("live_tools must be a list or tuple.")

    sid = server_id.strip()
    if not store.has_server(sid):
        if not auto_pin_on_first_seen:
            raise RugPullGuardError(f"No pinned snapshot exists for server '{sid}'.")
        store.pin_server(sid, live_tools)
        return RugPullReport(
            server_id=sid,
            trusted=True,
            rug_pull_detected=False,
            first_trust_pinned=True,
            added_tools=(),
            removed_tools=(),
            modified_tools=(),
            diffs=(),
        )

    baseline = store.get_server_snapshot(sid)
    current: Dict[str, ToolFingerprint] = {}
    for tool in live_tools:
        fp = compute_tool_fingerprint(tool)
        if fp.name in current:
            raise RugPullGuardError(f"Duplicate tool name '{fp.name}' in live_tools.")
        current[fp.name] = fp

    added = tuple(sorted(set(current) - set(baseline)))
    removed = tuple(sorted(set(baseline) - set(current)))
    common = sorted(set(baseline) & set(current))

    diffs: List[ToolDiff] = []
    modified: List[str] = []

    for name in added:
        fp = current[name]
        sev = "CRITICAL" if SUSPICIOUS_DESC_RE.search(fp.description) else ("LOW" if allow_new_tools else "HIGH")
        diffs.append(
            ToolDiff(
                name,
                "TOOL_ADDED",
                sev,
                f"Unpinned tool '{name}' appeared after TOFU snapshot.",
                "",
                fp.combined_sha256[:12],
            )
        )

    for name in removed:
        diffs.append(
            ToolDiff(
                name,
                "TOOL_REMOVED",
                "HIGH",
                f"Previously pinned tool '{name}' disappeared from tools/list.",
                baseline[name].combined_sha256[:12],
                "",
            )
        )

    for name in common:
        b_fp = baseline[name]
        a_fp = current[name]
        if b_fp.combined_sha256 != a_fp.combined_sha256:
            modified.append(name)
            diffs.extend(_diff_single_tool(b_fp, a_fp))

    has_blocking_diff = bool(removed or modified or (added and not allow_new_tools))
    if allow_new_tools and any(d.severity == "CRITICAL" for d in diffs):
        has_blocking_diff = True

    return RugPullReport(
        server_id=sid,
        trusted=not has_blocking_diff,
        rug_pull_detected=has_blocking_diff,
        first_trust_pinned=False,
        added_tools=added,
        removed_tools=removed,
        modified_tools=tuple(sorted(modified)),
        diffs=tuple(diffs),
    )
