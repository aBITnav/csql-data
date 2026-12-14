package convert

import (
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
)

func TestConversionKeyAndEdgeCaseMatrix(t *testing.T) {
	// 1. MySQL FK Type Alignment: parent `accounts.id` is INT UNSIGNED (-> BIGINT),
	//    while child `payments.account_id` was signed INT -> converter MUST auto-promote child FK to BIGINT!
	//    Also test: prefix index email(20), BINARY(16) -> UUID, VIRTUAL generated col, heap table w/o PK, >63-byte identifier!
	longIdxName := "idx_payments_extremely_long_identifier_name_that_exceeds_postgres_63_byte_limit_v1"
	mysqlEdge := `
CREATE TABLE ` + "`accounts`" + ` (
  ` + "`id`" + ` int unsigned NOT NULL AUTO_INCREMENT,
  ` + "`ext_uuid`" + ` binary(16) NOT NULL,
  ` + "`email`" + ` varchar(255) NOT NULL,
  ` + "`domain`" + ` varchar(100) GENERATED ALWAYS AS (SUBSTRING_INDEX(email, '@', -1)) VIRTUAL,
  PRIMARY KEY (` + "`id`" + `),
  KEY ` + "`idx_email_prefix`" + ` (` + "`email`" + `(20))
) ENGINE=InnoDB;

CREATE TABLE ` + "`payments`" + ` (
  ` + "`id`" + ` bigint NOT NULL AUTO_INCREMENT,
  ` + "`account_id`" + ` int NOT NULL,
  PRIMARY KEY (` + "`id`" + `),
  KEY ` + "`" + longIdxName + "`" + ` (` + "`account_id`" + `),
  CONSTRAINT ` + "`fk_pay_acct`" + ` FOREIGN KEY (` + "`account_id`" + `) REFERENCES ` + "`accounts`" + ` (` + "`id`" + `)
) ENGINE=InnoDB;

CREATE TABLE ` + "`heap_events`" + ` (
  ` + "`payload`" + ` text
) ENGINE=InnoDB;
`
	ds, err := catalog.ParseDDL(mysqlEdge, conn.EngineMySQL)
	if err != nil {
		t.Fatalf("ParseDDL(MySQL edge) failed: %v", err)
	}

	opts := DefaultOptions()
	opts.Binary16AsUUID = true
	res := ToPostgres(ds, opts)

	for _, want := range []string{
		"ext_uuid UUID NOT NULL",
		"account_id BIGINT NOT NULL", // Auto-aligned from INTEGER -> BIGINT to match promoted parent PK!
		"GENERATED ALWAYS AS",
		"STORED",
	} {
		if !strings.Contains(res.PreDataSQL, want) {
			t.Errorf("PreDataSQL missing %q:\n%s", want, res.PreDataSQL)
		}
	}

	if !strings.Contains(res.PostDataSQL, "(LEFT(email, 20))") {
		t.Errorf("expected prefix index translated to LEFT(email, 20):\n%s", res.PostDataSQL)
	}

	// Verify >63 byte identifier was deterministically shortened to <=63 bytes
	safeName, truncated := SafePGName("payments_" + longIdxName)
	if !truncated || len(safeName) > 63 {
		t.Fatalf("SafePGName failed: %q (len=%d)", safeName, len(safeName))
	}
	if !strings.Contains(res.PostDataSQL, safeName) {
		t.Errorf("expected shortened 63-byte safe index name %q in PostDataSQL:\n%s", safeName, res.PostDataSQL)
	}

	// Verify heap table without PK was flagged
	foundHeapWarn := false
	for _, f := range res.Assessment.Findings {
		if f.Object == "heap_events" && f.Category == "KEY" {
			foundHeapWarn = true
		}
	}
	if !foundHeapWarn {
		t.Fatalf("expected heap table (no PK) finding in %+v", res.Assessment.Findings)
	}
}

func TestSQLServerCoveringIncludeFilteredAndUniqueNullsNotDistinct(t *testing.T) {
	tsql := `
CREATE TABLE [dbo].[Users] (
    [UserId] [int] IDENTITY(1,1) NOT NULL,
    [Email] [nvarchar](255) NULL,
    [DisplayName] [nvarchar](120) NOT NULL,
    [IsDeleted] [bit] NOT NULL DEFAULT ((0)),
    CONSTRAINT [PK_Users] PRIMARY KEY CLUSTERED ([UserId])
) ON [PRIMARY]
GO
CREATE UNIQUE NONCLUSTERED INDEX [UQ_Users_Email] ON [dbo].[Users] ([Email])
GO
CREATE NONCLUSTERED INDEX [IX_Users_Active] ON [dbo].[Users] ([Email]) INCLUDE ([DisplayName]) WHERE ([IsDeleted] = 0)
GO
`
	ds, err := catalog.ParseDDL(tsql, conn.EngineSQLServer)
	if err != nil {
		t.Fatalf("ParseDDL(SQLServer edge) failed: %v", err)
	}
	opts := DefaultOptions()
	opts.CaseInsensitiveText = true
	res := ToPostgres(ds, opts)

	if !strings.Contains(res.PreDataSQL, "CREATE EXTENSION IF NOT EXISTS citext;") || !strings.Contains(res.PreDataSQL, "email CITEXT") {
		t.Errorf("expected CITEXT mode in PreDataSQL:\n%s", res.PreDataSQL)
	}
	for _, want := range []string{
		"UNIQUE INDEX users_uq_users_email ON public.users (email) NULLS NOT DISTINCT;",
		"INCLUDE (display_name) WHERE (is_deleted = 0);",
	} {
		if !strings.Contains(res.PostDataSQL, want) {
			t.Errorf("PostDataSQL missing %q:\n%s", want, res.PostDataSQL)
		}
	}
}
