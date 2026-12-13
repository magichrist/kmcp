"""Single execution engine — hardened for resilience.

3-layer defense:
  1. asyncio.wait_for with enforced timeout (tool can't hang server)
  2. Watchdog thread kills stuck executions
  3. Semaphore prevents resource exhaustion from concurrent calls
"""

from __future__ import annotations

import asyncio
import contextvars
import gc
import inspect
import json
import logging
import os
import threading
import time
import uuid

from kmcp.config import config
from kmcp.isolation import StepLimits
from kmcp.logging_utils import log_execution
from kmcp.models import ExecutionResult, utc_now_iso
from kmcp.scope import check_scope, load_scope
from kmcp.security import sanitize_command_parts
from kmcp.utils.process import kill_process_tree

logger = logging.getLogger("kmcp.execution")

# Context budget: only a small prefix of each stream is returned to the agent.
# Full output is written to an artifact file and referenced when truncated.
MAX_OUTPUT = config.max_output_bytes


def _cap_output(
    req_id: str,
    tool: str,
    command: str,
    stdout: str,
    stderr: str,
) -> tuple[str, str, bool, bool, str | None]:
    """Return agent-sized streams plus truncation metadata.

    When either stream exceeds ``MAX_OUTPUT``, the complete output is written
    under ``artifact_dir/outputs`` and the returned strings are prefixes only.
    ``MAX_OUTPUT <= 0`` disables truncation (explicit unlimited mode).
    """
    limit = MAX_OUTPUT
    if limit <= 0:
        return stdout, stderr, False, False, None
    out_truncated = len(stdout) > limit
    err_truncated = len(stderr) > limit
    if not (out_truncated or err_truncated):
        return stdout, stderr, False, False, None

    artifact_path: str | None = None
    if config.output_artifacts:
        try:
            from pathlib import Path

            out_dir = Path(config.artifact_dir) / "outputs"
            out_dir.mkdir(parents=True, exist_ok=True)
            safe_tool = "".join(c if c.isalnum() or c in "-_" else "_" for c in tool)[:60]
            path = out_dir / f"{req_id}_{safe_tool}.json"
            path.write_text(
                json.dumps(
                    {
                        "tool": tool,
                        "command": command,
                        "stdout": stdout,
                        "stderr": stderr,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            artifact_path = str(path)
        except Exception:  # artifact write must never break execution
            logger.debug("failed to persist full output artifact for %s", req_id, exc_info=True)
    return (
        stdout[:limit],
        stderr[:limit],
        out_truncated,
        err_truncated,
        artifact_path,
    )

# Per-request progress callback, set by the MCP handler so tool executions
# report progress without each tool needing to thread the callback through.
_progress_ctx: contextvars.ContextVar = contextvars.ContextVar("kmcp_progress", default=None)


def set_progress_cb(cb) -> contextvars.Token | None:
    """Set the current task's progress callback; returns a token to reset."""
    if cb is None:
        return None
    return _progress_ctx.set(cb)


def reset_progress_cb(token) -> None:
    if token is not None:
        _progress_ctx.reset(token)


async def _call_progress(progress_cb, completed: int, total: int) -> None:
    """Invoke a progress callback, supporting sync and async callables."""
    result = progress_cb(completed, total)
    if inspect.isawaitable(result):
        await result


async def _spawn_isolated_tracked(
    cmd: list[str],
    limits: StepLimits,
    timeout: float,
    on_proc=None,
) -> tuple[int, str, str, float]:
    """Run a non-shell command with the isolation guard, exposing the process.

    Mirrors ``kmcp.isolation.spawn_isolated`` (best-effort rlimits, wall-clock
    timeout, process-tree kill on expiry) but hands the live subprocess to
    ``on_proc`` so the engine can terminate it on cancellation or through
    kill_job / watchdog / force_cleanup. On cancellation the tree is killed
    and the cancellation is re-raised.
    """
    import shutil

    from kmcp.isolation import _SYSTEM, _posix_rlimit_preexec

    start = time.monotonic()
    binary = cmd[0] if cmd else "unknown"
    if not shutil.which(binary):
        return -1, "", f"Binary not found: {binary}", round(time.monotonic() - start, 3)

    preexec_fn = _posix_rlimit_preexec(limits) if _SYSTEM == "Linux" else None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=limits.cwd,
            env=limits.env,
            start_new_session=True,
            preexec_fn=preexec_fn,
        )
    except FileNotFoundError:
        return -1, "", f"Binary not found: {binary}", round(time.monotonic() - start, 3)
    except Exception as exc:
        logger.exception("execution: failed to spawn %s", binary)
        return -1, "", f"Internal error: {type(exc).__name__}", round(time.monotonic() - start, 3)

    if on_proc is not None:
        on_proc(proc)

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        exit_code = proc.returncode or 0
    except (TimeoutError, asyncio.TimeoutError):
        await kill_process_tree(proc)
        try:
            stdout_bytes, stderr_bytes = await proc.communicate()
        except Exception:  # noqa: BLE001
            stdout_bytes, stderr_bytes = b"", b""
        stderr_text = stderr_bytes.decode("utf-8", "replace") if stderr_bytes else ""
        stderr_text = (
            f"Timed out after {timeout}s\n{stderr_text}".strip()
            if stderr_text
            else f"Timed out after {timeout}s"
        )
        return -1, "", stderr_text, round(time.monotonic() - start, 3)
    except asyncio.CancelledError:
        await kill_process_tree(proc)
        raise

    stdout = stdout_bytes.decode("utf-8", errors="replace") if stdout_bytes else ""
    stderr = stderr_bytes.decode("utf-8", errors="replace") if stderr_bytes else ""
    return exit_code, stdout, stderr, round(time.monotonic() - start, 3)


def _enforce_scope(tool_name: str | None, target: str | None) -> None:
    """Scope enforcement hook.

    Called before any command is executed. Loads the authorization scope
    from the environment and raises :class:`ValueError`` if the target or
    operation is out of scope. A permissive (allow-all) scope is the
    default, so executions are unaffected unless scope is configured.
    """
    if target is None and tool_name is None:
        return
    check_scope(target, tool_name, load_scope())


class ExecutionEngine:
    """Runs subprocess commands with timeout, captures output, returns structured results.

    Hardened against:
    - Tool subprocess hangs (asyncio.wait_for timeout)
    - Tool subprocess zombies (kill_process_tree)
    - Event loop starvation (semaphore with max_concurrent)
    - Stuck executions (watchdog thread)
    """

    def __init__(self) -> None:
        self._semaphore = asyncio.Semaphore(config.max_concurrent)
        self._active: dict[str, str] = {}  # request_id → tool
        self._request_times: dict[str, float] = {}  # request_id → start monotonic
        self._procs: dict[str, asyncio.subprocess.Process] = {}  # request_id → process
        self._loop: asyncio.AbstractEventLoop | None = None  # loop owning spawned procs
        self._watchdog_running = False
        self._request_count = 0
        self._error_count = 0
        self._lock = threading.Lock()

    def _start_watchdog(self) -> None:
        """Start background watchdog that kills stuck executions."""
        if self._watchdog_running:
            return
        self._watchdog_running = True

        def _watchdog():
            while self._watchdog_running:
                time.sleep(5)
                now = time.monotonic()
                stuck = [
                    (rid, self._active.get(rid, "unknown"), t)
                    for rid, t in list(self._request_times.items())
                    if now - t > config.max_timeout + 30
                ]
                for rid, tool, t in stuck:
                    logger.warning(
                        "watchdog: request=%s tool=%s stuck for %.0fs — force cleaning",
                        rid,
                        tool,
                        now - t,
                    )
                    self._pop_and_kill(rid)

        t = threading.Thread(target=_watchdog, daemon=True, name="exec-watchdog")
        t.start()

    def _schedule_kill(self, proc: asyncio.subprocess.Process) -> None:
        """Kill a registered process from a sync context (watchdog / cleanup)."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            asyncio.run_coroutine_threadsafe(kill_process_tree(proc), loop)
        except RuntimeError:  # loop stopped between the check and scheduling
            pass

    def _pop_and_kill(self, req_id: str) -> asyncio.subprocess.Process | None:
        """Stop tracking a request and schedule termination of its process."""
        self._active.pop(req_id, None)
        self._request_times.pop(req_id, None)
        proc = self._procs.pop(req_id, None)
        if proc is not None:
            self._schedule_kill(proc)
        return proc

    def _cleanup_request(self, req_id: str) -> None:
        # The process has already been killed by the relevant timeout /
        # cancellation / kill path — only the tracking entries are dropped.
        self._active.pop(req_id, None)
        self._request_times.pop(req_id, None)
        self._procs.pop(req_id, None)

    async def execute(
        self,
        command: list[str] | str,
        tool: str = "generic_command",
        timeout: int | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        request_id: str | None = None,
        progress_cb: object | None = None,
        target: str | None = None,
        assessment_id: str | None = None,
        job_id: str | None = None,
    ) -> ExecutionResult:
        """Execute a command and return structured result. Never raises.
        If command is a str, runs via create_subprocess_shell (for shell commands).
        If command is a list, runs via create_subprocess_exec (for direct binary exec).
        progress_cb, if given, is called as progress_cb(completed, total) over time.

        ``target`` is assessed against the configured authorization scope before
        execution; out-of-scope targets are rejected. ``assessment_id`` and
        ``job_id`` are opaque handles stored on result records for traceability.
        """
        self._start_watchdog()
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:  # defensive — execute() is always awaited
            self._loop = None
        req_id = request_id or uuid.uuid4().hex[:12]
        try:
            effective_timeout = min(int(timeout or config.default_timeout), config.max_timeout)
        except (ValueError, TypeError):
            effective_timeout = config.default_timeout

        use_shell = isinstance(command, str)
        command_str = command if use_shell else " ".join(command)

        # ── Scope enforcement hook ─────────────────────────────────────
        # Reject out-of-scope targets / operations before any command runs.
        try:
            _enforce_scope(tool, target)
        except ValueError as exc:
            now = utc_now_iso()
            result = ExecutionResult(
                tool=tool,
                command=command_str,
                stdout="",
                stderr=f"Scope violation: {exc}",
                exit_code=-1,
                success=False,
                timed_out=False,
                duration=0.0,
                start_time=now,
                end_time=now,
            )
            log_execution(result)
            return result

        if not use_shell:
            command = sanitize_command_parts(command)

        if cwd is not None and not cwd.strip():
            cwd = None

        logger.info(
            "request=%s executing tool=%s command=%s timeout=%d shell=%s",
            req_id,
            tool,
            command_str,
            effective_timeout,
            use_shell,
        )

        start_time = utc_now_iso()
        start_monotonic = time.monotonic()
        if progress_cb is None:
            progress_cb = _progress_ctx.get()
        if progress_cb is not None:
            try:
                await _call_progress(progress_cb, 0, 100)
            except Exception:  # noqa: BLE001
                progress_cb = None

        try:
            async with self._semaphore:
                self._active[req_id] = tool
                self._request_times[req_id] = start_monotonic

                try:
                    exec_env = env if env is not None else os.environ.copy()
                    system_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/games:/usr/games"
                    existing = exec_env.get("PATH", "")
                    exec_env["PATH"] = f"{existing}:{system_path}" if existing else system_path

                    if use_shell:
                        # ── Shell mode (generic_command) ──
                        # Keep existing behavior: /bin/bash -c supports pipes,
                        # redirects, and shell builtins.
                        try:
                            proc = await asyncio.create_subprocess_exec(
                                "/bin/bash",
                                "-c",
                                command,
                                stdout=asyncio.subprocess.PIPE,
                                stderr=asyncio.subprocess.PIPE,
                                cwd=cwd,
                                env=exec_env,
                                start_new_session=True,
                            )
                        except FileNotFoundError:
                            elapsed = time.monotonic() - start_monotonic
                            binary = "/bin/bash"
                            hint = "install it with 'apt install bash'"
                            result = ExecutionResult(
                                tool=tool,
                                command=command_str,
                                stdout="",
                                stderr=f"Binary not found: {binary} — {hint}",
                                exit_code=-1,
                                success=False,
                                timed_out=False,
                                duration=round(elapsed, 3),
                                start_time=start_time,
                                end_time=utc_now_iso(),
                            )
                            log_execution(result)
                            return result
                        self._procs[req_id] = proc

                        heartbeat_task = None
                        if progress_cb is not None:

                            async def _heartbeat():
                                # Three milestones instead of nineteen: each
                                # progress event is a conversation turn.
                                try:
                                    for progress_pct in (25, 50, 75):
                                        await asyncio.sleep(max(effective_timeout / 4.0, 0.25))
                                        await _call_progress(progress_cb, progress_pct, 100)
                                except Exception:  # noqa: BLE001, S110
                                    pass

                            heartbeat_task = asyncio.create_task(_heartbeat())

                        try:
                            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                                proc.communicate(),
                                timeout=effective_timeout,
                            )
                        except (TimeoutError, asyncio.TimeoutError):
                            try:
                                os.killpg(proc.pid, 9)
                            except (ProcessLookupError, OSError):
                                try:
                                    proc.kill()
                                except ProcessLookupError:
                                    pass
                            try:
                                await proc.wait()
                            except Exception:  # noqa: BLE001
                                pass
                            elapsed = time.monotonic() - start_monotonic
                            result = ExecutionResult(
                                tool=tool,
                                command=command_str,
                                stdout="",
                                stderr="Execution timed out",
                                exit_code=-1,
                                success=False,
                                timed_out=True,
                                duration=round(elapsed, 3),
                                start_time=start_time,
                                end_time=utc_now_iso(),
                            )
                            log_execution(result)
                            return result
                        except asyncio.CancelledError:
                            # Cancellation is a BaseException: it bypasses the
                            # timeout branch above. Kill the detached process
                            # group before letting cancellation propagate.
                            try:
                                await kill_process_tree(proc)
                            except Exception:  # noqa: BLE001
                                pass
                            raise
                        finally:
                            if heartbeat_task is not None:
                                heartbeat_task.cancel()

                        elapsed = time.monotonic() - start_monotonic
                        full_stdout = stdout_bytes.decode("utf-8", errors="replace")
                        full_stderr = stderr_bytes.decode("utf-8", errors="replace")
                        capped_out, capped_err, out_trunc, err_trunc, artifact = _cap_output(
                            req_id, tool, command_str, full_stdout, full_stderr
                        )
                        result = ExecutionResult(
                            tool=tool,
                            command=command_str,
                            stdout=capped_out,
                            stderr=capped_err,
                            exit_code=proc.returncode if proc.returncode is not None else 0,
                            success=(proc.returncode == 0),
                            timed_out=False,
                            duration=round(elapsed, 3),
                            start_time=start_time,
                            end_time=utc_now_iso(),
                            stdout_truncated=out_trunc,
                            stderr_truncated=err_trunc,
                            artifact_path=artifact,
                        )
                        log_execution(result)
                        return result
                    else:
                        # ── Non-shell mode (nmap, katana, enum4linux, …) ──
                        # Use the isolation guard: per-step rlimits (Linux) +
                        # wall-clock timeout + process-tree kill on expiry.
                        limits = StepLimits(
                            timeout=effective_timeout,
                            cwd=cwd,
                            env=exec_env,
                        )
                        try:
                            (
                                exit_code,
                                stdout_str,
                                stderr_str,
                                _duration,
                            ) = await _spawn_isolated_tracked(
                                command,
                                limits,
                                effective_timeout,
                                on_proc=lambda proc: self._procs.__setitem__(req_id, proc),
                            )
                        except FileNotFoundError:
                            elapsed = time.monotonic() - start_monotonic
                            binary = command[0] if command else "unknown"
                            logger.warning(
                                "request=%s tool=%s binary not found: %s",
                                req_id,
                                tool,
                                binary,
                            )
                            result = ExecutionResult(
                                tool=tool,
                                command=command_str,
                                stdout="",
                                stderr=f"Binary not found: {binary} — check PATH",
                                exit_code=-1,
                                success=False,
                                timed_out=False,
                                duration=round(elapsed, 3),
                                start_time=start_time,
                                end_time=utc_now_iso(),
                            )
                            log_execution(result)

                            return result
                        elapsed = time.monotonic() - start_monotonic
                        timed_out = exit_code == -1 and "Timed out" in (stderr_str or "")
                        # Cap agent-facing output; full streams go to an artifact.
                        capped_out, capped_err, out_trunc, err_trunc, artifact = _cap_output(
                            req_id, tool, command_str, stdout_str or "", stderr_str or ""
                        )
                        result = ExecutionResult(
                            tool=tool,
                            command=command_str,
                            stdout=capped_out,
                            stderr=capped_err,
                            exit_code=exit_code,
                            success=(exit_code == 0),
                            timed_out=timed_out,
                            duration=round(_duration, 3) if _duration else round(elapsed, 3),
                            start_time=start_time,
                            end_time=utc_now_iso(),
                            stdout_truncated=out_trunc,
                            stderr_truncated=err_trunc,
                            artifact_path=artifact,
                        )
                        log_execution(result)
                        if progress_cb is not None:
                            try:
                                await _call_progress(progress_cb, 100, 100)
                            except Exception:  # noqa: BLE001
                                pass
                        return result

                finally:
                    self._cleanup_request(req_id)

        except asyncio.CancelledError:
            logger.warning("request=%s execution cancelled", req_id)
            with self._lock:
                self._error_count += 1
            # Cancellation must reach the caller; the process tree has already
            # been killed by the mode-specific handler above.
            raise
        except Exception as e:
            elapsed = time.monotonic() - start_monotonic
            logger.exception("request=%s unexpected execution error", req_id)
            with self._lock:
                self._error_count += 1
            return ExecutionResult(
                tool=tool,
                command=command_str,
                stdout="",
                stderr=f"Internal error: {type(e).__name__}",
                exit_code=-1,
                success=False,
                timed_out=False,
                duration=round(elapsed, 3),
                start_time=start_time,
                end_time=utc_now_iso(),
            )
        finally:
            self._cleanup_request(req_id)
            with self._lock:
                self._request_count += 1

    @property
    def active_count(self) -> int:
        return len(self._active)

    def get_stuck_executions(self) -> list[dict]:
        """Return list of potentially stuck executions."""
        now = time.monotonic()
        stuck = []
        for req_id, tool in list(self._active.items()):
            start_t = self._request_times.get(req_id, now)
            elapsed = now - start_t
            if elapsed > config.default_timeout:
                stuck.append(
                    {
                        "request_id": req_id,
                        "tool": tool,
                        "elapsed_seconds": round(elapsed, 1),
                    }
                )
        return stuck

    def get_active_jobs(self) -> list[dict]:
        """Return a list of currently active tool executions.

        Each entry: {"request_id": str, "tool": str, "elapsed_seconds": float}.
        """
        now = time.monotonic()
        with self._lock:
            return [
                {
                    "request_id": req_id,
                    "tool": tool,
                    "elapsed_seconds": round(now - self._request_times.get(req_id, now), 3),
                }
                for req_id, tool in self._active.items()
            ]

    async def kill_job(self, request_id: str) -> bool:
        """Kill a specific active execution by request ID.

        Terminates the subprocess (process tree) and removes it from tracking.
        Returns True if the job was found and killed, False if unknown.
        """
        proc = None
        with self._lock:
            if request_id not in self._active and request_id not in self._procs:
                return False
            proc = self._procs.pop(request_id, None)
            self._active.pop(request_id, None)
            self._request_times.pop(request_id, None)

        if proc is not None:
            try:
                await kill_process_tree(proc)
            except Exception:
                logger.warning("monitor: failed to kill job %s", request_id, exc_info=True)
        return True

    def force_cleanup(self) -> int:
        """Force cleanup of all tracked requests. Returns count cleaned."""
        with self._lock:
            count = len(self._active)
            procs = list(self._procs.values())
            self._active.clear()
            self._request_times.clear()
            self._procs.clear()
        for proc in procs:
            self._schedule_kill(proc)
        gc.collect()
        return count

    def get_stats(self) -> dict:
        """Get engine statistics."""
        with self._lock:
            return {
                "active_executions": self.active_count,
                "total_requests": self._request_count,
                "total_errors": self._error_count,
                "max_concurrent": config.max_concurrent,
            }


engine = ExecutionEngine()
