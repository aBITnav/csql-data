package catalog

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/aBITnav/csql-data/internal/conn"
)

// introspectOracle reads live schema metadata from Oracle's USER_TABLES / USER_TAB_COLUMNS / USER_CONSTRAINTS
// over the pure-Go go-ora/v2 driver.
func introspectOracle(ctx context.Context, db *sql.DB, database string) (DatabaseSchema, error) {
	ds := DatabaseSchema{Engine: conn.EngineOracle, Database: database}

	rows, err := db.QueryContext(ctx, `SELECT table_name, NVL(num_rows, 0) FROM user_tables ORDER BY table_name`)
	if err != nil {
		return ds, fmt.Errorf("introspecting oracle user_tables: %w", err)
	}
	tblMap := map[string]*Table{}
	var order []string
	for rows.Next() {
		var name string
		var numRows int64
		if err := rows.Scan(&name, &numRows); err == nil {
			t := &Table{Schema: "public", Name: name, ApproxRows: numRows}
			tblMap[name] = t
			order = append(order, name)
		}
	}
	_ = rows.Close()

	colRows, err := db.QueryContext(ctx, `
		SELECT table_name, column_name, data_type, NVL(data_length, 0), NVL(data_precision, 0), NVL(data_scale, 0), nullable
		FROM user_tab_columns
		ORDER BY table_name, column_id`)
	if err != nil {
		return ds, fmt.Errorf("introspecting oracle user_tab_columns: %w", err)
	}
	for colRows.Next() {
		var tName, cName, dType, nullable string
		var dLen, dPrec, dScale int
		if err := colRows.Scan(&tName, &cName, &dType, &dLen, &dPrec, &dScale, &nullable); err != nil {
			continue
		}
		tbl, ok := tblMap[tName]
		if !ok {
			continue
		}
		rawType := dType
		if dPrec > 0 {
			rawType = fmt.Sprintf("%s(%d,%d)", dType, dPrec, dScale)
		} else if dLen > 0 && strings.Contains(strings.ToUpper(dType), "CHAR") {
			rawType = fmt.Sprintf("%s(%d)", dType, dLen)
		}
		tbl.Columns = append(tbl.Columns, Column{
			Name:      cName,
			RawType:   rawType,
			DataType:  strings.ToLower(dType),
			Length:    dLen,
			Precision: dPrec,
			Scale:     dScale,
			Nullable:  strings.EqualFold(nullable, "Y"),
		})
	}
	_ = colRows.Close()

	pkRows, err := db.QueryContext(ctx, `
		SELECT c.table_name, cc.column_name
		FROM user_constraints c
		JOIN user_cons_columns cc ON c.constraint_name = cc.constraint_name
		WHERE c.constraint_type = 'P'
		ORDER BY c.table_name, cc.position`)
	if err == nil {
		for pkRows.Next() {
			var tName, cName string
			if pkRows.Scan(&tName, &cName) == nil {
				if tbl, ok := tblMap[tName]; ok {
					tbl.PrimaryKey = append(tbl.PrimaryKey, cName)
				}
			}
		}
		_ = pkRows.Close()
	}

	for _, name := range order {
		ds.Tables = append(ds.Tables, *tblMap[name])
	}
	return ds, nil
}
