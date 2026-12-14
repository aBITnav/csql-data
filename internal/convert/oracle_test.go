package convert

import (
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
)

func TestOracleDDLAndPLSQLRoutineConversionToPostgres(t *testing.T) {
	oraDDL := `
CREATE TABLE HR.EMPLOYEES (
  EMP_ID NUMBER(10,0) PRIMARY KEY,
  DEPT_CODE NUMBER(4,0) NOT NULL,
  FULL_NAME VARCHAR2(120 CHAR) NOT NULL,
  SALARY NUMBER(12,2) DEFAULT 0,
  BIO CLOB,
  AVATAR BLOB,
  GUID RAW(16) DEFAULT SYS_GUID(),
  HIRE_DATE DATE DEFAULT SYSDATE,
  DOC XMLTYPE
);
/
CREATE OR REPLACE PROCEDURE HR.LOG_HIRE(p_emp_id NUMBER, p_name VARCHAR2) IS
BEGIN
  DBMS_OUTPUT.PUT_LINE(NVL(p_name, 'unknown'));
  IF p_emp_id <= 0 THEN
    RAISE_APPLICATION_ERROR(-20001, 'invalid employee id');
  END IF;
END;
/
`
	ds, err := catalog.ParseDDL(oraDDL, conn.EngineOracle)
	if err != nil {
		t.Fatalf("ParseDDL(oracle) failed: %v", err)
	}
	if len(ds.Tables) != 1 || len(ds.Routines) != 1 {
		t.Fatalf("expected 1 Oracle table & 1 routine, got %d tables / %d routines", len(ds.Tables), len(ds.Routines))
	}

	opts := DefaultOptions()
	opts.Binary16AsUUID = true
	res := ToPostgres(ds, opts)

	checks := []string{
		`emp_id BIGINT`,
		`dept_code SMALLINT`,
		`full_name VARCHAR(120)`,
		`salary NUMERIC(12,2)`,
		`bio TEXT`,
		`avatar BYTEA`,
		`guid UUID DEFAULT gen_random_uuid()`,
		`hire_date TIMESTAMP(0) WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP`,
		`doc XML`,
	}
	for _, want := range checks {
		if !strings.Contains(res.PreDataSQL, want) {
			t.Errorf("expected %q in PreDataSQL:\n%s", want, res.PreDataSQL)
		}
	}

	routineChecks := []string{
		`CREATE OR REPLACE PROCEDURE hr.log_hire`,
		`COALESCE(`,
		`RAISE NOTICE '%',`,
		`RAISE EXCEPTION 'invalid employee id'`,
	}
	for _, want := range routineChecks {
		if !strings.Contains(res.RoutinesSQL, want) {
			t.Errorf("expected %q in RoutinesSQL:\n%s", want, res.RoutinesSQL)
		}
	}
}
