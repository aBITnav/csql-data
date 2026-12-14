package cdc

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"testing"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	_ "modernc.org/sqlite"
)

func TestDecodePGOutputBinaryRelationInsertAndDelete(t *testing.T) {
	rels := make(map[uint32]PGOutputRelation)

	// Build PGOutput 'R' message: relID=101, schema="public", table="users", cols=["id","email"]
	var relBuf bytes.Buffer
	relBuf.WriteByte('R')
	_ = binary.Write(&relBuf, binary.BigEndian, uint32(101))
	relBuf.WriteString("public\x00users\x00")
	relBuf.WriteByte('d')
	_ = binary.Write(&relBuf, binary.BigEndian, uint16(2))
	for _, c := range []string{"id", "email"} {
		relBuf.WriteByte(0)
		relBuf.WriteString(c + "\x00")
		_ = binary.Write(&relBuf, binary.BigEndian, uint32(25))
		_ = binary.Write(&relBuf, binary.BigEndian, uint32(0))
	}
	if ev, err := DecodePGOutputMessage(relBuf.Bytes(), rels); err != nil || ev != nil {
		t.Fatalf("unexpected relation decode result: ev=%+v err=%v", ev, err)
	}

	// Build PGOutput 'I' message: relID=101, 'N', 2 text cols ("42", "ada@cloud.dev")
	var insBuf bytes.Buffer
	insBuf.WriteByte('I')
	_ = binary.Write(&insBuf, binary.BigEndian, uint32(101))
	insBuf.WriteByte('N')
	_ = binary.Write(&insBuf, binary.BigEndian, uint16(2))
	for _, v := range []string{"42", "ada@cloud.dev"} {
		insBuf.WriteByte('t')
		_ = binary.Write(&insBuf, binary.BigEndian, uint32(len(v)))
		insBuf.WriteString(v)
	}
	ev, err := DecodePGOutputMessage(insBuf.Bytes(), rels)
	if err != nil || ev == nil || ev.Op != OpInsert || ev.After["email"] != "ada@cloud.dev" {
		t.Fatalf("unexpected insert event: %+v (%v)", ev, err)
	}

	// Build PGOutput 'D' message: hard delete of id=42
	var delBuf bytes.Buffer
	delBuf.WriteByte('D')
	_ = binary.Write(&delBuf, binary.BigEndian, uint32(101))
	delBuf.WriteByte('K')
	_ = binary.Write(&delBuf, binary.BigEndian, uint16(2))
	delBuf.WriteByte('t')
	_ = binary.Write(&delBuf, binary.BigEndian, uint32(2))
	delBuf.WriteString("42")
	delBuf.WriteByte('n') // email null in key tuple
	delEv, err := DecodePGOutputMessage(delBuf.Bytes(), rels)
	if err != nil || delEv == nil || delEv.Op != OpDelete || delEv.PK["id"] != "42" {
		t.Fatalf("unexpected delete event: %+v (%v)", delEv, err)
	}
}

func TestLiveSQLiteNativeCDCPropagatesInsertUpdateAndHardDelete(t *testing.T) {
	ctx := context.Background()
	src, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	tgt, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer tgt.Close()

	ddl := `CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER)`
	for _, db := range []*sql.DB{src, tgt} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
	}

	tbl := catalog.Table{
		Name:       "items",
		PrimaryKey: []string{"id"},
		Columns:    []catalog.Column{{Name: "id"}, {Name: "name"}, {Name: "qty"}},
	}
	if err := InstallSQLiteCDCTriggers(ctx, src, tbl); err != nil {
		t.Fatal(err)
	}

	// Perform INSERT, UPDATE, and HARD DELETE on source
	if _, err := src.Exec(`INSERT INTO items VALUES (1,'widget',10),(2,'gadget',5)`); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Exec(`UPDATE items SET qty = 25 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Exec(`DELETE FROM items WHERE id = 2`); err != nil {
		t.Fatal(err)
	}

	events, err := ReadSQLiteCDCEvents(ctx, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 4 {
		t.Fatalf("expected 4 CDC events (2 ins, 1 upd, 1 del), got %d", len(events))
	}

	ins, upd, del, err := ApplyChangeEvents(ctx, tgt, conn.EngineSQLite, events)
	if err != nil {
		t.Fatal(err)
	}
	if ins != 2 || upd != 1 || del != 1 {
		t.Fatalf("expected ins=2 upd=1 del=1, got %d/%d/%d", ins, upd, del)
	}

	var count, qty int
	if err := tgt.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected 1 surviving row after hard DELETE propagation, got %d", count)
	}
	if err := tgt.QueryRow(`SELECT qty FROM items WHERE id = 1`).Scan(&qty); err != nil {
		t.Fatal(err)
	}
	if qty != 25 {
		t.Fatalf("expected updated qty=25, got %d", qty)
	}
}
