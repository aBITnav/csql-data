package datagen

import (
	"fmt"
	"strings"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
)

// PresetSchema returns a ready-to-use multi-table relational schema for instant dummy/load-test data generation.
// Supported presets: ecommerce, saas, fintech, iot.
func PresetSchema(preset string, engine conn.Engine) (catalog.DatabaseSchema, error) {
	sch := "public"
	if engine == conn.EngineSQLite {
		sch = "main"
	} else if engine == conn.EngineSQLServer {
		sch = "dbo"
	}

	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "ecommerce", "shop":
		return catalog.DatabaseSchema{
			Engine: engine,
			Tables: []catalog.Table{
				{
					Schema: sch, Name: "customers",
					Columns: []catalog.Column{
						{Name: "id", DataType: "bigint", AutoIncrement: true, Nullable: false},
						{Name: "email", DataType: "varchar", Length: 200, Nullable: false},
						{Name: "full_name", DataType: "varchar", Length: 120, Nullable: false},
						{Name: "country_code", DataType: "varchar", Length: 8, Nullable: false},
						{Name: "is_active", DataType: "boolean", Nullable: false},
						{Name: "created_at", DataType: "timestamp", Nullable: false},
					},
					PrimaryKey: []string{"id"},
				},
				{
					Schema: sch, Name: "products",
					Columns: []catalog.Column{
						{Name: "id", DataType: "bigint", AutoIncrement: true, Nullable: false},
						{Name: "sku", DataType: "varchar", Length: 64, Nullable: false},
						{Name: "product_name", DataType: "varchar", Length: 160, Nullable: false},
						{Name: "price_usd", DataType: "numeric", Precision: 12, Scale: 2, Nullable: false},
						{Name: "metadata", DataType: "json", Nullable: true},
					},
					PrimaryKey: []string{"id"},
				},
				{
					Schema: sch, Name: "orders",
					Columns: []catalog.Column{
						{Name: "id", DataType: "bigint", AutoIncrement: true, Nullable: false},
						{Name: "customer_id", DataType: "bigint", Nullable: false},
						{Name: "product_id", DataType: "bigint", Nullable: false},
						{Name: "status", DataType: "varchar", Length: 32, EnumValues: []string{"pending", "paid", "shipped", "cancelled"}, Nullable: false},
						{Name: "currency", DataType: "varchar", Length: 8, Nullable: false},
						{Name: "amount", DataType: "numeric", Precision: 12, Scale: 2, Nullable: false},
						{Name: "created_at", DataType: "timestamp", Nullable: false},
					},
					PrimaryKey: []string{"id"},
					ForeignKeys: []catalog.ForeignKey{
						{Name: "fk_orders_customer", Columns: []string{"customer_id"}, RefSchema: sch, RefTable: "customers", RefColumns: []string{"id"}},
						{Name: "fk_orders_product", Columns: []string{"product_id"}, RefSchema: sch, RefTable: "products", RefColumns: []string{"id"}},
					},
				},
			},
		}, nil

	case "fintech", "ledger":
		return catalog.DatabaseSchema{
			Engine: engine,
			Tables: []catalog.Table{
				{
					Schema: sch, Name: "accounts",
					Columns: []catalog.Column{
						{Name: "id", DataType: "bigint", AutoIncrement: true, Nullable: false},
						{Name: "owner_name", DataType: "varchar", Length: 140, Nullable: false},
						{Name: "owner_email", DataType: "varchar", Length: 200, Nullable: false},
						{Name: "currency", DataType: "varchar", Length: 8, Nullable: false},
						{Name: "balance", DataType: "numeric", Precision: 18, Scale: 4, Nullable: false},
						{Name: "created_at", DataType: "timestamp", Nullable: false},
					},
					PrimaryKey: []string{"id"},
				},
				{
					Schema: sch, Name: "ledger_entries",
					Columns: []catalog.Column{
						{Name: "id", DataType: "bigint", AutoIncrement: true, Nullable: false},
						{Name: "account_id", DataType: "bigint", Nullable: false},
						{Name: "entry_type", DataType: "varchar", Length: 16, EnumValues: []string{"debit", "credit", "fee", "reversal"}, Nullable: false},
						{Name: "amount", DataType: "numeric", Precision: 18, Scale: 4, Nullable: false},
						{Name: "payload", DataType: "json", Nullable: true},
						{Name: "posted_at", DataType: "timestamp", Nullable: false},
					},
					PrimaryKey: []string{"id"},
					ForeignKeys: []catalog.ForeignKey{
						{Name: "fk_ledger_account", Columns: []string{"account_id"}, RefSchema: sch, RefTable: "accounts", RefColumns: []string{"id"}},
					},
				},
			},
		}, nil

	case "saas":
		return catalog.DatabaseSchema{
			Engine: engine,
			Tables: []catalog.Table{
				{
					Schema: sch, Name: "tenants",
					Columns: []catalog.Column{
						{Name: "id", DataType: "bigint", AutoIncrement: true, Nullable: false},
						{Name: "tenant_name", DataType: "varchar", Length: 120, Nullable: false},
						{Name: "plan_tier", DataType: "varchar", Length: 32, EnumValues: []string{"free", "pro", "enterprise"}, Nullable: false},
						{Name: "created_at", DataType: "timestamp", Nullable: false},
					},
					PrimaryKey: []string{"id"},
				},
				{
					Schema: sch, Name: "audit_events",
					Columns: []catalog.Column{
						{Name: "id", DataType: "bigint", AutoIncrement: true, Nullable: false},
						{Name: "tenant_id", DataType: "bigint", Nullable: false},
						{Name: "actor_email", DataType: "varchar", Length: 200, Nullable: false},
						{Name: "action_code", DataType: "varchar", Length: 64, Nullable: false},
						{Name: "details", DataType: "json", Nullable: true},
						{Name: "occurred_at", DataType: "timestamp", Nullable: false},
					},
					PrimaryKey: []string{"id"},
					ForeignKeys: []catalog.ForeignKey{
						{Name: "fk_audit_tenant", Columns: []string{"tenant_id"}, RefSchema: sch, RefTable: "tenants", RefColumns: []string{"id"}},
					},
				},
			},
		}, nil

	case "iot":
		return catalog.DatabaseSchema{
			Engine: engine,
			Tables: []catalog.Table{
				{
					Schema: sch, Name: "devices",
					Columns: []catalog.Column{
						{Name: "id", DataType: "bigint", AutoIncrement: true, Nullable: false},
						{Name: "device_code", DataType: "varchar", Length: 64, Nullable: false},
						{Name: "region", DataType: "varchar", Length: 32, EnumValues: []string{"us-central1", "europe-west1", "asia-south1"}, Nullable: false},
						{Name: "is_online", DataType: "boolean", Nullable: false},
					},
					PrimaryKey: []string{"id"},
				},
				{
					Schema: sch, Name: "telemetry_readings",
					Columns: []catalog.Column{
						{Name: "id", DataType: "bigint", AutoIncrement: true, Nullable: false},
						{Name: "device_id", DataType: "bigint", Nullable: false},
						{Name: "temperature_c", DataType: "double", Nullable: false},
						{Name: "battery_pct", DataType: "int", Nullable: false},
						{Name: "payload", DataType: "json", Nullable: true},
						{Name: "recorded_at", DataType: "timestamp", Nullable: false},
					},
					PrimaryKey: []string{"id"},
					ForeignKeys: []catalog.ForeignKey{
						{Name: "fk_telemetry_device", Columns: []string{"device_id"}, RefSchema: sch, RefTable: "devices", RefColumns: []string{"id"}},
					},
				},
			},
		}, nil

	default:
		return catalog.DatabaseSchema{}, fmt.Errorf("unsupported dummy preset %q (supported: ecommerce, fintech, saas, iot)", preset)
	}
}

// ParseCustomTableSpec parses a shorthand spec like `id:bigint,email:varchar,amount:numeric,payload:json`
// into a ready-to-seed catalog.Table.
func ParseCustomTableSpec(tableName, spec string, engine conn.Engine) (catalog.Table, error) {
	sch := "public"
	if engine == conn.EngineSQLite {
		sch = "main"
	} else if engine == conn.EngineSQLServer {
		sch = "dbo"
	}
	tbl := catalog.Table{Schema: sch, Name: strings.TrimSpace(tableName)}
	if tbl.Name == "" {
		tbl.Name = "dummy_records"
	}
	parts := strings.Split(spec, ",")
	for i, p := range parts {
		kv := strings.SplitN(strings.TrimSpace(p), ":", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[0]) == "" || strings.TrimSpace(kv[1]) == "" {
			return catalog.Table{}, fmt.Errorf("invalid column spec %q (expected name:type)", p)
		}
		name := strings.TrimSpace(kv[0])
		typ := strings.ToLower(strings.TrimSpace(kv[1]))
		col := catalog.Column{Name: name, DataType: typ, RawType: typ, Nullable: i > 0}
		if i == 0 && strings.Contains(typ, "int") {
			col.AutoIncrement = true
			col.Nullable = false
			tbl.PrimaryKey = []string{name}
		}
		tbl.Columns = append(tbl.Columns, col)
	}
	if len(tbl.Columns) == 0 {
		return catalog.Table{}, fmt.Errorf("at least one column is required in --columns")
	}
	return tbl, nil
}

// RenderBootstrapDDL produces valid CREATE TABLE statements for creating dummy preset tables
// directly on PostgreSQL, MySQL, SQL Server, or SQLite.
func RenderBootstrapDDL(ds catalog.DatabaseSchema, engine conn.Engine) string {
	if engine == conn.EnginePostgres {
		res := convert.ToPostgres(ds, convert.DefaultOptions())
		return res.PreDataSQL + "\n" + res.PostDataSQL
	}

	sorted, _ := catalog.TopoSort(ds.Tables)
	var b strings.Builder
	for _, t := range sorted {
		var cols []string
		for _, c := range t.Columns {
			dt := mapSimpleType(engine, c)
			line := fmt.Sprintf("  %s %s", quoteSimple(engine, c.Name), dt)
			if !c.Nullable {
				line += " NOT NULL"
			}
			cols = append(cols, line)
		}
		if len(t.PrimaryKey) > 0 {
			pks := make([]string, len(t.PrimaryKey))
			for i, pk := range t.PrimaryKey {
				pks[i] = quoteSimple(engine, pk)
			}
			cols = append(cols, fmt.Sprintf("  PRIMARY KEY (%s)", strings.Join(pks, ", ")))
		}
		for _, fk := range t.ForeignKeys {
			fcols := make([]string, len(fk.Columns))
			for i, fc := range fk.Columns {
				fcols[i] = quoteSimple(engine, fc)
			}
			rcols := make([]string, len(fk.RefColumns))
			for i, rc := range fk.RefColumns {
				rcols[i] = quoteSimple(engine, rc)
			}
			cols = append(cols, fmt.Sprintf("  FOREIGN KEY (%s) REFERENCES %s (%s)",
				strings.Join(fcols, ", "), quoteSimple(engine, fk.RefTable), strings.Join(rcols, ", ")))
		}
		fmt.Fprintf(&b, "CREATE TABLE IF NOT EXISTS %s (\n%s\n);\n\n", quoteSimple(engine, t.Name), strings.Join(cols, ",\n"))
	}
	return b.String()
}

func mapSimpleType(engine conn.Engine, c catalog.Column) string {
	dt := strings.ToLower(c.DataType)
	switch engine {
	case conn.EngineSQLite:
		switch {
		case strings.Contains(dt, "int"):
			return "INTEGER"
		case strings.Contains(dt, "double"), strings.Contains(dt, "float"), strings.Contains(dt, "real"), strings.Contains(dt, "num"), strings.Contains(dt, "dec"):
			return "REAL"
		case strings.Contains(dt, "bool"):
			return "INTEGER"
		case strings.Contains(dt, "blob"), strings.Contains(dt, "bytea"):
			return "BLOB"
		default:
			return "TEXT"
		}
	case conn.EngineMySQL:
		switch {
		case dt == "bigint":
			return "BIGINT"
		case dt == "int", dt == "integer":
			return "INT"
		case dt == "boolean", dt == "bool":
			return "TINYINT(1)"
		case dt == "numeric", dt == "decimal":
			return "DECIMAL(18,4)"
		case dt == "double":
			return "DOUBLE"
		case dt == "timestamp":
			return "DATETIME"
		case dt == "json", dt == "jsonb":
			return "JSON"
		default:
			return "VARCHAR(255)"
		}
	default: // SQL Server
		switch {
		case dt == "bigint":
			return "BIGINT"
		case dt == "int", dt == "integer":
			return "INT"
		case dt == "boolean", dt == "bool":
			return "BIT"
		case dt == "numeric", dt == "decimal":
			return "DECIMAL(18,4)"
		case dt == "double":
			return "FLOAT"
		case dt == "timestamp":
			return "DATETIME2"
		default:
			return "NVARCHAR(255)"
		}
	}
}

func quoteSimple(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + id + "`"
	case conn.EngineSQLServer:
		return "[" + id + "]"
	default:
		return `"` + id + `"`
	}
}
