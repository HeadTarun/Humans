"""
services/tools/executor.py

ToolExecutor provides a central boundary for executing tools.
It handles resolution, caching, rate limiting, and failure semantics.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
import importlib
from datetime import datetime, timezone
from typing import Any, Callable, Awaitable

from app.contracts.common import ExecutionId
from app.contracts.investigation import InvestigationState
from app.contracts.tool import (
    ToolDefinition,
    ToolExecutionRequest,
    ToolExecutionResult,
    ToolExecutionStatus,
)
from app.services.investigation.tool_registry import get_tool
from .cache import get_tool_cache

logger = logging.getLogger(__name__)

# Type for tool handlers: async def handler(request, state, package=None) -> dict[str, Any]
ToolHandler = Callable[..., Awaitable[dict[str, Any]]]

class ToolExecutor:
    """Central boundary for tool execution."""
    
    def __init__(self):
        self._handlers: dict[str, ToolHandler] = {}
        
    def _resolve_handler(self, handler_ref: str) -> ToolHandler:
        """Resolve a dotted path to a callable."""
        if handler_ref in self._handlers:
            return self._handlers[handler_ref]
            
        # e.g. "investigation.tools.virustotal_lookup" -> "app.services.tools.handlers.virustotal_lookup" -> "handle"
        # For Stage 3 MVP, we'll map the registry keys directly to handlers in app.services.tools.handlers
        module_name = handler_ref.split(".")[-1]
        full_module_path = f"app.services.tools.handlers.{module_name}"
        
        try:
            module = importlib.import_module(full_module_path)
            handler = getattr(module, "handle")
            self._handlers[handler_ref] = handler
            return handler
        except (ImportError, AttributeError) as e:
            logger.error(f"Failed to resolve handler {handler_ref}: {e}")
            raise ValueError(f"Could not resolve handler: {handler_ref}") from e

    async def execute(
        self, 
        request: ToolExecutionRequest, 
        state: InvestigationState,
        package: Any = None
    ) -> ToolExecutionResult:
        """Execute a tool with full semantics."""
        started_at = datetime.now(timezone.utc)
        execution_id = str(uuid.uuid4())
        
        try:
            tool_def = get_tool(request.tool_name)
        except KeyError as e:
            return ToolExecutionResult(
                execution_id=execution_id,
                tool_name=request.tool_name,
                status=ToolExecutionStatus.FAILED,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                error=str(e)
            )

        # 1. Resolve Handler
        try:
            handler = self._resolve_handler(tool_def.handler_ref)
        except ValueError as e:
            return ToolExecutionResult(
                execution_id=execution_id,
                tool_name=request.tool_name,
                status=ToolExecutionStatus.FAILED,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                error=str(e)
            )
            
        # 2. Check Cache
        # Cache checking logic goes here (simplified for executor shell)
        # Detailed caching happens in the adapters usually, or we can wrap the inputs.
            
        # 3. Execute
        try:
            # We pass package if needed (local tools like canonicalizer might need it)
            timeout = max(0.001, state.budget_remaining.max_latency_ms / 1000)
            async with asyncio.timeout(timeout):
                output = await handler(request, state, package=package)
            
            completed_at = datetime.now(timezone.utc)
            latency_ms = (completed_at - started_at).total_seconds() * 1000

            # Handlers signal a *recoverable* failure (model unavailable, bad
            # input, provider error, etc.) by returning a dict instead of
            # raising — e.g. {"error": "...", "status": "failed"}. If we
            # ignore this and always report SUCCESS, callers observe a tool
            # in `tools_used` that produced zero evidence with no failure
            # recorded anywhere (see §34 of the recovery spec: tools_used
            # containing "url_ml" while ml_signals is empty). Detect that
            # convention here so failure is never silently reported as
            # success.
            execution_metadata: dict[str, Any] = {}
            if isinstance(output, dict) and "_execution" in output:
                # Reserved internal transport field. It is removed before the
                # provider result reaches the evidence normaliser.
                execution_metadata = dict(output.pop("_execution") or {})

            external_calls_made = int(execution_metadata.get("external_calls_made", 0))
            # A configured external adapter makes one request per handler
            # invocation unless the handler explicitly reports otherwise.
            if tool_def.external_api and "external_calls_made" not in execution_metadata:
                external_calls_made = 1

            if isinstance(output, dict) and output.get("status") == "failed":
                return ToolExecutionResult(
                    execution_id=execution_id,
                    tool_name=request.tool_name,
                    status=ToolExecutionStatus.FAILED,
                    started_at=started_at,
                    completed_at=completed_at,
                    latency_ms=latency_ms,
                    error=str(output.get("error") or "Tool reported failure"),
                    output=output,
                    provider=execution_metadata.get("provider"),
                    cache_hit=bool(execution_metadata.get("cache_hit", False)),
                    external_calls_made=external_calls_made,
                )

            return ToolExecutionResult(
                execution_id=execution_id,
                tool_name=request.tool_name,
                status=ToolExecutionStatus.SUCCESS,
                started_at=started_at,
                completed_at=completed_at,
                latency_ms=latency_ms,
                output=output,
                provider=execution_metadata.get("provider"),
                cache_hit=bool(execution_metadata.get("cache_hit", False)),
                external_calls_made=external_calls_made,
            )
            
        except TimeoutError:
            return ToolExecutionResult(
                execution_id=execution_id,
                tool_name=request.tool_name,
                status=ToolExecutionStatus.TIMEOUT,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                error="Investigation time budget reached",
                external_calls_made=1 if tool_def.external_api else 0,
            )
        except Exception as exc:
            logger.warning("Tool failure tool=%s category=%s", request.tool_name, type(exc).__name__)
            category = str(exc)
            known = {
                "PROVIDER_NOT_CONFIGURED", "PROVIDER_UNAVAILABLE", "RATE_LIMITED",
                "MALFORMED_PROVIDER_RESPONSE", "SSRF_BLOCKED_IP", "SSRF_BLOCKED_URL",
            }
            request_sent = category not in {"PROVIDER_NOT_CONFIGURED", "SSRF_BLOCKED_IP", "SSRF_BLOCKED_URL"}
            return ToolExecutionResult(
                execution_id=execution_id,
                tool_name=request.tool_name,
                status=ToolExecutionStatus.RATE_LIMITED if category == "RATE_LIMITED" else ToolExecutionStatus.FAILED,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                error=category if category in known else "Tool execution failed",
                external_calls_made=int(tool_def.external_api and request_sent),
            )
