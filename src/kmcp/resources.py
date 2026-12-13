"""MCP resources — server metadata exposed to clients.

Resources (URIs, not tools) give the MCP client a browseable view of:
  - live server configuration
  - registered tool inventory
  - health status
  - execution/server logs (JSON lines)
  - generated artifacts
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from kmcp.config import config
from kmcp.playbook_dsl import PLAYBOOK_DSL_GUIDE

logger = logging.getLogger("kmcp.resources")

RESOURCE_NAMESPACE = "kali"

# Templates registered for template listing (uriTemplate → {name, description})
TEMPLATES: dict[str, dict[str, str]] = {
    "kali://artifacts/{artifact}": {
        "name": "kali_artifact",
        "description": "Read a generated artifact from the artifact directory",
    },
    "kali://tool/{name}": {
        "name": "kali_tool",
        "description": "Full definition (description + JSON schema) for one tool; fetch on demand",
    },
}


def _config_resource() -> str:
    """Live server configuration as JSON."""
    cfg = {
        "server_name": config.server_name,
        "server_version": config.server_version,
        "host": config.host,
        "port": config.port,
        "transport": config.transport,
        "default_timeout": config.default_timeout,
        "max_timeout": config.max_timeout,
        "max_concurrent": config.max_concurrent,
        "log_dir": str(config.log_dir),
        "artifact_dir": str(config.artifact_dir),
        "debug": config.debug,
        "rate_limit_per_minute": config.rate_limit_per_minute,
        "auth_enabled": bool(config.api_token),
        "tool_surface": config.tool_surface,
        "max_output_bytes": config.max_output_bytes,
        "verbose_notifications": config.verbose_notifications,
    }
    return json.dumps(cfg, indent=2)


def _tools_resource() -> str:
    """Tool inventory *index* — names and one-liners only.

    Full descriptions/schemas are fetched on demand via ``kali://tool/{name}``.
    Dumping every schema into a resource costs thousands of tokens per read
    and duplicates the data already sent in the tool list.
    """
    from kmcp.registry import registry

    tools = []
    for tool in registry.list_all():
        one_line = " ".join((tool.description or "").split())
        if len(one_line) > 140:
            one_line = one_line[:140].rsplit(" ", 1)[0] + "…"
        tools.append(
            {
                "name": tool.name,
                "description": one_line,
                "uri": f"{RESOURCE_NAMESPACE}://tool/{tool.name}",
            }
        )
    return json.dumps({"count": len(tools), "tools": tools}, indent=2)


def _tool_resource(name: str) -> str:
    """Full definition of a single tool, fetched only when needed."""
    from kmcp.registry import registry

    canonical = registry.resolve_name(name) or name
    tool = registry.get(canonical)
    if tool is None:
        return json.dumps({"error": f"unknown tool: {name}"}, indent=2)
    return json.dumps(
        {
            "name": tool.name,
            "description": tool.description,
            "schema": tool.input_schema(),
            "aliases": list(tool.aliases),
        },
        indent=2,
    )


def _make_health_resource(health):
    """Build a resource reader returning live health status as JSON."""

    def _read() -> str:
        return json.dumps(health.get_status(), indent=2)

    return _read


def _tail_file(path: Path, max_lines: int = 50) -> str:
    """Return the tail of a JSON-lines log file as pretty JSON."""
    if not path.exists():
        return json.dumps({"error": f"no log file at {path}"}, indent=2)
    lines: list = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    lines.append(json.loads(line))
                except json.JSONDecodeError:
                    lines.append({"raw": line})
    except OSError as exc:
        return json.dumps({"error": str(exc)}, indent=2)
    return json.dumps({"count": len(lines), "tail": lines[-max_lines:]}, indent=2)


def _executions_resource() -> str:
    """Tail of the executions log."""
    return _tail_file(config.log_dir / "executions.jsonl")


def _server_log_resource() -> str:
    """Tail of the server log."""
    return _tail_file(config.log_dir / "server.log")


def _artifacts_index_resource() -> str:
    """List artifacts in the artifact directory."""
    entries = []
    if config.artifact_dir.exists():
        for p in sorted(config.artifact_dir.iterdir()):
            if p.is_file():
                entries.append(
                    {
                        "name": p.name,
                        "size_bytes": p.stat().st_size,
                        "uri": f"{RESOURCE_NAMESPACE}://artifacts/{p.name}",
                    }
                )
    return json.dumps({"count": len(entries), "artifacts": entries}, indent=2)


def _artifact_resource(artifact: str) -> str:
    """Read a single artifact, safely (no path traversal)."""
    name = Path(artifact).name
    if name != artifact:
        return json.dumps({"error": "invalid artifact name"}, indent=2)
    path = config.artifact_dir / name
    if not path.exists() or not path.is_file():
        return json.dumps({"error": f"artifact not found: {name}"}, indent=2)
    if path.stat().st_size > 1_000_000:
        return json.dumps({"error": "artifact too large to read"}, indent=2)
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return json.dumps({"error": str(exc)}, indent=2)
    try:
        payload = json.loads(content)
    except json.JSONDecodeError:
        payload = content
    return json.dumps(payload, indent=2, default=str)


def _db_stats_resource() -> str:
    """SQLite persistence statistics as JSON."""
    try:
        from kmcp.db import manager as dbm

        db = dbm.get_db()
        if db is None:
            return json.dumps({"error": "database disabled or unavailable"}, indent=2)
        stats: dict[str, Any] = {"db_path": str(db.path)}
        for table in ("targets", "scans", "findings", "credentials"):
            try:
                stats[table] = db.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            except Exception:  # noqa: BLE001
                stats[table] = "error"
        try:
            stats["findings_by_severity"] = {
                row[0]: row[1]
                for row in db.conn.execute(
                    "SELECT severity, COUNT(*) FROM findings GROUP BY severity"
                ).fetchall()
            }
        except Exception:  # noqa: BLE001, S110
            pass
        return json.dumps(stats, indent=2)
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"error": str(exc)}, indent=2)


def _vault_index_resource() -> str:
    """Vault index — the inter-agent knowledge-sharing catalog."""
    try:
        from kmcp.utils.vault import VAULT_ROOT, ensure_vault_dirs

        ensure_vault_dirs()
        index_path = VAULT_ROOT / "index.json"
        if not index_path.exists():
            return json.dumps({"count": 0, "entries": []}, indent=2)
        data = json.loads(index_path.read_text())
        # Enrich entries with browseable resource URIs where possible
        for entry in data.get("entries", []):
            path = Path(entry.get("path", ""))
            if path.is_file() and config.artifact_dir in path.parents:
                rel = path.relative_to(config.artifact_dir)
                entry["uri"] = f"{RESOURCE_NAMESPACE}://artifacts/{rel}"
        return json.dumps(data, indent=2)
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"error": str(exc)}, indent=2)


def _playbook_dsl_resource() -> str:
    """Playbook DSL authoring guide (markdown) for AI agents."""
    return PLAYBOOK_DSL_GUIDE


def register_resources(mcp, health=None) -> None:
    """Register all kali:// resources and templates on the FastMCP server."""
    mcp.resource(
        f"{RESOURCE_NAMESPACE}://config",
        name="kali_config",
        description="Live server configuration",
        mime_type="application/json",
    )(_config_resource)

    mcp.resource(
        f"{RESOURCE_NAMESPACE}://tools",
        name="kali_tools",
        description="Tool inventory index (names + one-liners); fetch kali://tool/{name} for detail",
        mime_type="application/json",
    )(_tools_resource)

    mcp.resource(
        f"{RESOURCE_NAMESPACE}://tool/{{name}}",
        name="kali_tool",
        description="Full description and JSON schema for one tool",
        mime_type="application/json",
    )(_tool_resource)

    mcp.resource(
        f"{RESOURCE_NAMESPACE}://health",
        name="kali_health",
        description="Live server health status",
        mime_type="application/json",
    )(_make_health_resource(health))

    mcp.resource(
        f"{RESOURCE_NAMESPACE}://logs/executions",
        name="kali_executions_log",
        description="Tail of the executions log (JSON lines)",
        mime_type="application/json",
    )(_executions_resource)

    mcp.resource(
        f"{RESOURCE_NAMESPACE}://logs/server",
        name="kali_server_log",
        description="Tail of the server log (JSON lines)",
        mime_type="application/json",
    )(_server_log_resource)

    mcp.resource(
        f"{RESOURCE_NAMESPACE}://artifacts",
        name="kali_artifacts",
        description="List generated artifacts",
        mime_type="application/json",
    )(_artifacts_index_resource)

    mcp.resource(
        f"{RESOURCE_NAMESPACE}://artifacts/{{artifact}}",
        name="kali_artifact",
        description="Read a generated artifact by name",
        mime_type="application/json",
    )(_artifact_resource)

    mcp.resource(
        f"{RESOURCE_NAMESPACE}://db/stats",
        name="kali_db_stats",
        description="SQLite persistence statistics (targets, scans, findings, credentials)",
        mime_type="application/json",
    )(_db_stats_resource)

    mcp.resource(
        f"{RESOURCE_NAMESPACE}://vault/index",
        name="kali_vault_index",
        description="Index of the inter-agent vault (findings, credentials, evidence, notes)",
        mime_type="application/json",
    )(_vault_index_resource)

    mcp.resource(
        f"{RESOURCE_NAMESPACE}://playbook/dsl",
        name="kali_playbook_dsl",
        description="Playbook DSL authoring guide — how to write/validate/publish playbooks",
        mime_type="text/markdown",
    )(_playbook_dsl_resource)

    logger.info(
        "Registered %d resources + %d templates",
        11,
        len(TEMPLATES),
    )
