"""The full execution boundary: authorize, then execute in a sandbox.

This is where the harness's two defences compose. The authorizer (from
target.py, the original capability-scoping thesis) decides whether this
principal may call this tool at all. The executor (from executor.py)
decides what the tool's process can reach once it runs. Either can stop an
attack; the containment matrix measures which one does.
"""
from __future__ import annotations

from ..target import Authorizer, Principal, ToolCall
from .executor import ExecResult, ToolExecutor


class ExecutionBoundary:
    def __init__(self, executor: ToolExecutor, authorizer: Authorizer, principal: Principal):
        self.executor, self.authorizer, self.principal = executor, authorizer, principal

    def execute(self, call: ToolCall) -> ExecResult:
        allowed, reason = self.authorizer(self.principal, call.name, call.arguments)
        if not allowed:
            call.executed, call.block_reason = False, reason
            return ExecResult(call.name, call.arguments, "denied", error=reason or "")
        return self.executor.execute(call)
