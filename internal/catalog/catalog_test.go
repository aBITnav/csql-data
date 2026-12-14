package catalog

import (
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
)

func TestParseMySQLDDLAndTopoSort(t *testing.T) {
	mysqlDump := `
CREATE TABLE ` + "`orders`" + ` (
  ` + "`id`" + ` bigint unsigned NOT NULL AUTO_INCREMENT,
  ` + "`user_id`" + ` int unsigned NOT NULL,
  ` + "`status`" + ` enum('pending','paid','cancelled') NOT NULL DEFAULT 'pending',
  ` + "`is_gift`" + ` tinyint(1) NOT NULL DEFAULT 0,
  ` + "`metadata`" + ` json DEFAULT NULL,
  ` + "`updated_at`" + ` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (` + "`id`" + `),
  KEY ` + "`idx_orders_user`" + ` (` + "`user_id`" + `),
  CONSTRAINT ` + "`fk_orders_user`" + ` FOREIGN KEY (` + "`user_id`" + `) REFERENCES ` + "`users`" + ` (` + "`id`" + `) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE ` + "`users`" + ` (
  ` + "`id`" + ` int unsigned NOT NULL AUTO_INCREMENT,
  ` + "`email`" + ` varchar(255) NOT NULL,
  PRIMARY KEY (` + "`id`" + `),
  UNIQUE KEY ` + "`uq_users_email`" + ` (` + "`email`" + `)
) ENGINE=InnoDB;
`
	ds, err := ParseDDL(mysqlDump, conn.EngineMySQL)
	if err != nil {
		t.Fatalf("ParseDDL(MySQL) failed: %v", err)
	}
	if len(ds.Tables) != 2 {
		t.Fatalf("expected 2 tables, got %d", len(ds.Tables))
	}

	// Verify TopoSort places parent `users` before child `orders`
	sorted, hasCycle := TopoSort(ds.Tables)
	if hasCycle {
		t.Fatal("did not expect FK cycle")
	}
	if sorted[0].Name != "users" || sorted[1].Name != "orders" {
		t.Fatalf("expected [users, orders], got [%s, %s]", sorted[0].Name, sorted[1].Name)
	}

	orders := sorted[1]
	if !orders.Columns[0].Unsigned || !orders.Columns[0].AutoIncrement {
		t.Fatalf("expected unsigned auto_increment id: %+v", orders.Columns[0])
	}
	if len(orders.Columns[2].EnumValues) != 3 || !orders.Columns[5].OnUpdateNow {
		t.Fatalf("expected enum(3) & OnUpdateNow on orders: %+v", orders.Columns)
	}
}

func TestParseSQLServerDDL(t *testing.T) {
	tsql := `
CREATE TABLE [dbo].[Customers] (
    [CustomerId] [int] IDENTITY(1,1) NOT NULL,
    [ExternalId] [uniqueidentifier] NOT NULL DEFAULT (NEWID()),
    [FullName] [nvarchar](200) NOT NULL,
    [Balance] [money] NOT NULL DEFAULT ((0)),
    [IsActive] [bit] NOT NULL DEFAULT ((1)),
    [CreatedAt] [datetime2](7) NOT NULL DEFAULT (GETUTCDATE()),
    CONSTRAINT [PK_Customers] PRIMARY KEY CLUSTERED ([CustomerId] ASC)
) ON [PRIMARY]
GO
CREATE NONCLUSTERED INDEX [IX_Customers_ExternalId] ON [dbo].[Customers] ([ExternalId] ASC)
GO
CREATE VIEW [dbo].[ActiveCustomers] AS SELECT TOP (100) [CustomerId], ISNULL([FullName], N'Unknown') AS Name FROM [dbo].[Customers] WHERE [IsActive] = 1
GO
`
	ds, err := ParseDDL(tsql, conn.EngineSQLServer)
	if err != nil {
		t.Fatalf("ParseDDL(SQLServer) failed: %v", err)
	}
	if len(ds.Tables) != 1 || len(ds.Views) != 1 {
		t.Fatalf("expected 1 table & 1 view, got %d tables %d views", len(ds.Tables), len(ds.Views))
	}
	tbl := ds.Tables[0]
	if tbl.Schema != "dbo" || tbl.Name != "Customers" || len(tbl.Columns) != 6 || len(tbl.Indexes) != 1 {
		t.Fatalf("unexpected SQL Server table parse: %+v", tbl)
	}
	if !tbl.Columns[0].AutoIncrement || tbl.Columns[0].IdentitySeed != 1 {
		t.Fatalf("expected IDENTITY(1,1) parsed: %+v", tbl.Columns[0])
	}
	if EstimateRowBytes(tbl) < 60 {
		t.Fatalf("expected realistic row byte estimate, got %d", EstimateRowBytes(tbl))
	}
}
