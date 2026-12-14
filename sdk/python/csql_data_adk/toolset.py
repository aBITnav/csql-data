"""Native Google ADK (google-adk) BaseToolset & LlmAgent factory for csql-data."""

from __future__ import annotations

from typing import Any, Callable, List, Optional

from .client import CsqlDataClient, CsqlDataPolicy

# Use official google-adk classes when installed; fall back cleanly to lightweight duck-typed
# shims so the SDK can also be imported & unit-tested without mandatory heavy dependencies.
try:
    from google.adk.agents import LlmAgent as _ADKLlmAgent
    from google.adk.tools import FunctionTool as _ADKFunctionTool
    from google.adk.tools.base_toolset import BaseToolset as _ADKBaseToolset

    HAS_GOOGLE_ADK = True
except ImportError:  # pragma: no cover - fallback when google-adk optional extra not installed
    HAS_GOOGLE_ADK = False
    _ADKLlmAgent = None

    class _ADKBaseToolset:  # type: ignore[no-redef]
        def __init__(self, **_: Any) -> None:
            pass

    class _ADKFunctionTool:  # type: ignore[no-redef]
        def __init__(self, func: Callable[..., Any]) -> None:
            self.func = func
            self.name = func.__name__
            self.description = (func.__doc__ or "").strip()

        def __call__(self, *args: Any, **kwargs: Any) -> Any:
            return self.func(*args, **kwargs)


class CsqlDataToolset(_ADKBaseToolset):
    """
    Google ADK BaseToolset exposing csql-data's multi-cloud DBA, migration, PII anonymization,
    sandbox snapshot/rollback, and Cloud SQL posture tools directly to `google.adk.agents.LlmAgent`.

    Dynamically honors `readonly_context.state` RBAC (`csql_read_only` / `allow_writes`) at runtime.
    """

    def __init__(
        self,
        binary: Optional[str] = None,
        allowed_sources: Optional[List[str]] = None,
        denied_tables: Optional[List[str]] = None,
        enforced_tenant_id: str = "",
        dlp_scrub: bool = True,
        allow_writes: bool = False,
        audit_log: Optional[str] = None,
    ) -> None:
        super().__init__()
        self.client = CsqlDataClient(
            binary=binary,
            policy=CsqlDataPolicy(
                allowed_sources=allowed_sources or [],
                denied_tables=denied_tables or [],
                enforced_tenant_id=enforced_tenant_id,
                dlp_scrub_responses=dlp_scrub,
                allow_writes=allow_writes,
            ),
            audit_log=audit_log,
        )
        self._read_tools = [
            _ADKFunctionTool(self.client.preflight_audit),
            _ADKFunctionTool(self.client.convert_ddl),
            _ADKFunctionTool(self.client.pii_scan),
            _ADKFunctionTool(self.client.get_schema_context),
            _ADKFunctionTool(self.client.sandbox_snapshot),
            _ADKFunctionTool(self.client.sandbox_diff),
            _ADKFunctionTool(self.client.impact_simulate),
            _ADKFunctionTool(self.client.vector_benchmark),
            _ADKFunctionTool(self.client.cloud_doctor),
            _ADKFunctionTool(self.client.scan_app_sql),
            _ADKFunctionTool(self.client.migrate_roles),
            _ADKFunctionTool(self.client.dr_drill),
            _ADKFunctionTool(self.client.redis_audit),
            _ADKFunctionTool(self.client.nosql_convert),
            _ADKFunctionTool(self.client.generate_dossier),
        ]
        self._write_tools = [
            _ADKFunctionTool(self.client.sandbox_restore),
            _ADKFunctionTool(self.client.eval_migration),
            _ADKFunctionTool(self.client.fuzz_schema),
            _ADKFunctionTool(self.client.subset_masked),
            _ADKFunctionTool(self.client.cloud_cp),
            _ADKFunctionTool(self.client.ai_fix_migration),
            _ADKFunctionTool(self.client.pipeline_run),
        ]

    async def get_tools(self, readonly_context: Optional[Any] = None) -> List[Any]:
        """Return authorized ADK FunctionTools dynamically based on policy and ADK session state."""
        allow_writes = self.client.policy.allow_writes
        state = getattr(readonly_context, "state", None)
        if isinstance(state, dict):
            if state.get("csql_read_only") is True or state.get("allow_writes") is False:
                allow_writes = False
        tools = list(self._read_tools)
        if allow_writes:
            tools.extend(self._write_tools)
        return tools

    async def close(self) -> None:
        self.client.close()


def create_cloudsql_agent(
    model: str = "gemini-2.5-flash",
    name: str = "csql_data_dba_agent",
    instruction: Optional[str] = None,
    toolset: Optional[CsqlDataToolset] = None,
    **toolset_kwargs: Any,
) -> Any:
    """Create a turnkey Google ADK `LlmAgent` pre-equipped with `CsqlDataToolset`."""
    if not HAS_GOOGLE_ADK or _ADKLlmAgent is None:
        raise ImportError(
            "google-adk is required for create_cloudsql_agent(). Install with: pip install 'csql-data-adk[adk]'"
        )
    ts = toolset or CsqlDataToolset(**toolset_kwargs)
    return _ADKLlmAgent(
        name=name,
        model=model,
        description="Multi-cloud Cloud SQL / AWS RDS / Azure SQL migration, PII governance & sandbox SRE agent.",
        instruction=instruction
        or (
            "You are a principal Cloud SQL & multi-cloud database SRE. "
            "Always run preflight_audit, get_schema_context, impact_simulate, or cloud_doctor "
            "before recommending changes, and snapshot sandboxes before evaluating migrations."
        ),
        toolsets=[ts],
    )
