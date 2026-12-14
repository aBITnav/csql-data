# `csql-data-adk` — Python Google ADK Toolset & SDK for `csql-data`

Import `csql-data` directly into your **Google ADK (`google-adk`)** Python agents without shelling out to CLI commands per tool call.

```bash
pip install -e ./sdk/python
# With official Google ADK:
pip install -e './sdk/python[adk]'
```

```python
from csql_data_adk import CsqlDataToolset, create_cloudsql_agent

toolset = CsqlDataToolset(
    allowed_sources=["cloudsql://my-proj:us-central1:staging/app"],
    denied_tables=["payroll"],
    dlp_scrub=True,
    allow_writes=False,
)

agent = create_cloudsql_agent(model="gemini-2.5-flash", toolset=toolset)
```
