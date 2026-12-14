"""End-to-end Python ADK Toolset tests running live against the compiled csql-data engine."""

import asyncio
import os
import shutil
import sqlite3
import tempfile
import unittest

from csql_data_adk import CsqlDataClient, CsqlDataPolicy, CsqlDataToolset


class _FakeReadonlyContext:
    def __init__(self, state):
        self.state = state


class TestPythonADKToolset(unittest.TestCase):
    def setUp(self):
        self.binary = os.environ.get("CSQL_DATA_BIN") or shutil.which("csql-data") or os.path.expanduser("~/.local/bin/csql-data")
        if not os.path.exists(self.binary):
            self.skipTest(f"csql-data binary not found at {self.binary}")
        self.tmpdir = tempfile.mkdtemp(prefix="csql-py-adk-test-")
        self.db_path = os.path.join(self.tmpdir, "staging.db")
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, ssn TEXT)")
        conn.execute("INSERT INTO users VALUES (1, 'ceo@secret.io', '123-45-6789')")
        conn.commit()
        conn.close()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_adk_toolset_dynamic_rbac_policy_and_inline_dlp(self):
        db_uri = f"sqlite://{self.db_path}"
        snap_dir = os.path.join(self.tmpdir, "snaps")
        audit_log = os.path.join(self.tmpdir, "audit.jsonl")

        toolset = CsqlDataToolset(
            binary=self.binary,
            allowed_sources=[db_uri],
            denied_tables=["payroll"],
            dlp_scrub=True,
            allow_writes=True,
            audit_log=audit_log,
        )

        async def _run():
            # 1. Dynamic RBAC: full write-enabled session gets 22 tools (parity with Go ADK!); read-only gets 15
            all_tools = await toolset.get_tools(_FakeReadonlyContext({"allow_writes": True}))
            ro_tools = await toolset.get_tools(_FakeReadonlyContext({"csql_read_only": True}))
            self.assertEqual(len(all_tools), 22)
            self.assertEqual(len(ro_tools), 15)

            # 2. Confused-deputy block on unauthorized target
            with self.assertRaises(PermissionError):
                toolset.client.pii_scan("sqlite:///etc/unapproved.db")

            # 3. Impact simulation & Oracle -> AlloyDB DDL conversion
            imp = toolset.client.impact_simulate(rows=5_000_000, avg_row_bytes=256, indexes=3)
            self.assertGreater(imp["walGeneratedGb"], 0)
            self.assertGreater(imp["pitrArchiveGb"], 0)

            conv = toolset.client.convert_ddl(
                ddl="CREATE TABLE HR.EMP (ID NUMBER(10,0) PRIMARY KEY, NAME VARCHAR2(80 CHAR));",
                source_engine="oracle",
                target_dialect="alloydb",
            )
            self.assertIn("VARCHAR(80)", conv["preDataSql"])

            # 4. Sandbox snapshot -> insert raw PII -> sandbox_diff MUST scrub PII inline!
            toolset.client.sandbox_snapshot(source=db_uri, name="base", store_dir=snap_dir)
            c = sqlite3.connect(self.db_path)
            c.execute("INSERT INTO users VALUES (2, 'leak@victim.com', '987-65-4321')")
            c.commit()
            c.close()

            diff = toolset.client.sandbox_diff(source=db_uri, name="base", store_dir=snap_dir)
            raw = str(diff)
            self.assertNotIn("leak@victim.com", raw)
            self.assertNotIn("987-65-4321", raw)
            self.assertIn("@redacted.example.com", raw)

            # 5. One-call rollback restore
            rest = toolset.client.sandbox_restore(source=db_uri, name="base", store_dir=snap_dir)
            self.assertEqual(rest["restoredRows"], 1)

            await toolset.close()

        asyncio.run(_run())
        self.assertTrue(os.path.exists(audit_log))


if __name__ == "__main__":
    unittest.main()
