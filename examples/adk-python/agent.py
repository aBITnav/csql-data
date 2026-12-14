"""Example: Drop-in Google ADK (Python) Cloud SQL & Multi-Cloud DBA Agent using csql-data."""

import asyncio
from csql_data_adk import CsqlDataToolset, create_cloudsql_agent


async def main() -> None:
    toolset = CsqlDataToolset(
        allowed_sources=["sqlite://staging.db", "cloudsql://my-proj:us-central1:staging-pg/app"],
        denied_tables=["payroll"],
        enforced_tenant_id="tenant-staging",
        dlp_scrub=True,
        allow_writes=False,
    )

    # Create a Google ADK LlmAgent (requires `pip install google-adk`)
    agent = create_cloudsql_agent(
        model="gemini-2.5-flash",
        name="cloudsql_sre_agent",
        toolset=toolset,
    )
    print(f"ADK Agent '{agent.name}' ready with csql-data toolset!")
    await toolset.close()


if __name__ == "__main__":
    asyncio.run(main())
