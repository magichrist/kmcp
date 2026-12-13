"""File read tool — read files from the Kali machine."""

from __future__ import annotations

import json
import os

# Allowed directories for file reads (configurable via env)
import os as _os
from typing import Any

from kmcp.models import ExecutionResult, ToolError, utc_now_iso
from kmcp.responses import error_response, success_response
from kmcp.tools.base import BaseTool
from kmcp.validation import validate_required

_ALLOWED_DIRS_ENV = _os.getenv("MCP_ALLOWED_READ_DIRS", "")
ALLOWED_READ_DIRS = [d.strip() for d in _ALLOWED_DIRS_ENV.split(",") if d.strip()]


class FileReadTool(BaseTool):
    @property
    def name(self) -> str:
        return "file_read"

    @property
    def aliases(self) -> tuple[str, ...]:
        return ("read_file",)

    @property
    def description(self) -> str:
        return (
            "Read a file from the Kali machine. Returns the file content, "
            "size, and metadata. Use for reading scan results, configs, "
            "wordlists, reports, logs, or any file on the system."
        )

    @property
    def default_timeout(self) -> int:
        return 30

    def input_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Absolute path to the file to read",
                },
                "max_bytes": {
                    "type": "integer",
                    "description": "Maximum bytes to read (default 16KB). Use offset to page larger files.",
                    "default": 16384,
                },
                "offset": {
                    "type": "integer",
                    "description": "Byte offset to start reading from (default 0). Useful for large files.",
                    "default": 0,
                },
            },
            "required": ["path"],
        }

    def validate(self, arguments: dict[str, Any]) -> None:
        validate_required(arguments, "path")
        path = arguments["path"]
        if not isinstance(path, str) or not path.strip():
            raise ValueError("Path must be a non-empty string")
        # Path containment check (skip if no dirs configured = unrestricted)
        if ALLOWED_READ_DIRS:
            resolved = os.path.realpath(path)
            if not any(resolved.startswith(d + "/") or resolved == d for d in ALLOWED_READ_DIRS):
                raise ValueError(
                    f"Path not in allowed directories: {resolved}. "
                    f"Allowed: {', '.join(ALLOWED_READ_DIRS)}"
                )

    def build_command(self, arguments: dict[str, Any]) -> list[str]:
        return ["cat", arguments["path"]]

    async def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            self.validate(arguments)
        except ValueError as e:
            return error_response(ToolError(error="Validation error", details=str(e)))

        path = arguments["path"]
        max_bytes = arguments.get("max_bytes", 16384)
        offset = arguments.get("offset", 0)

        if not os.path.isfile(path):
            return error_response(
                ToolError(
                    error="File not found",
                    details=f"No such file: {path}",
                )
            )

        try:
            file_size = os.path.getsize(path)

            # Read in binary mode so max_bytes/offset are byte-accurate even
            # for multibyte UTF-8; decode only the bytes actually read.
            with open(path, "rb") as f:  # noqa: ASYNC230
                if offset > 0:
                    f.seek(offset)
                raw = f.read(max_bytes)

            content = raw.decode("utf-8", errors="replace")
            bytes_read = len(raw)
            truncated = (offset + bytes_read) < file_size

            result = ExecutionResult(
                tool=self.name,
                command=f"cat {path}",
                stdout=json.dumps(
                    {
                        "path": path,
                        "file_size": file_size,
                        "offset": offset,
                        "bytes_read": bytes_read,
                        "truncated": truncated,
                        "content": content,
                    }
                ),
                stderr="",
                exit_code=0,
                success=True,
                timed_out=False,
                duration=0.0,
                start_time=utc_now_iso(),
                end_time=utc_now_iso(),
            )

            return success_response(result)
        except Exception as e:  # noqa: BLE001
            return error_response(
                ToolError(
                    error="Read failed",
                    details=str(e),
                )
            )
