package learning

import (
	"bytes"
	"go/parser"
	"go/token"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCSVHeaderHasNoMessageContent(t *testing.T) {
	want := []string{"message_key", "scan_id", "created_at", "labeled_at", "label", "label_source", "weight", "tokens"}
	if !reflect.DeepEqual(CSVHeader, want) {
		t.Fatalf("CSVHeader = %v, want %v", CSVHeader, want)
	}
	for _, column := range CSVHeader {
		switch column {
		case "subject", "from", "to", "body", "sender":
			t.Fatalf("CSV header exposes message content column %q", column)
		}
	}
}

func TestCSVRoundTrip(t *testing.T) {
	examples := []Example{
		{
			MessageKey: "msg:0000000000000001", ScanID: 1,
			CreatedAt: testNow, LabeledAt: testNow.Add(time.Hour),
			Label: 1, LabelSource: LabelSourceAnalyst, Weight: 1,
			Tokens: []string{"a:1", "b:2"},
		},
		{
			MessageKey: "msg:0000000000000002", ScanID: 2,
			CreatedAt: testNow.Add(-time.Hour), LabeledAt: testNow,
			Label: 0, LabelSource: LabelSourceReport, Weight: 0.8,
		},
	}
	var buf bytes.Buffer
	if err := WriteCSV(&buf, examples); err != nil {
		t.Fatalf("write csv: %v", err)
	}
	got, err := ReadCSV(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("read csv: %v", err)
	}
	if len(got) != len(examples) {
		t.Fatalf("round-trip rows = %d, want %d", len(got), len(examples))
	}
	for i := range examples {
		if !reflect.DeepEqual(got[i], examples[i]) {
			t.Errorf("row %d = %+v, want %+v", i, got[i], examples[i])
		}
	}
}

func TestCSVRejectsUnknownOrMissingColumns(t *testing.T) {
	if _, err := ReadCSV(strings.NewReader("message_key,scan_id\nmsg:x,1\n")); err == nil {
		t.Fatal("missing columns accepted")
	}
	header := strings.Join(CSVHeader, ",") + ",subject\n"
	row := "msg:0000000000000001,1,2026-01-01T00:00:00Z,2026-01-01T00:00:00Z,1,analyst,1,a:1,secret subject\n"
	if _, err := ReadCSV(strings.NewReader(header + row)); err == nil {
		t.Fatal("unknown column accepted")
	}
}

func TestCSVRejectsOutOfRangeScanID(t *testing.T) {
	header := strings.Join(CSVHeader, ",") + "\n"
	// Columns: message_key,scan_id,created_at,labeled_at,label,label_source,weight,tokens
	for _, scanID := range []string{"-1", "9223372036854775808"} { // negative, > MaxInt64
		row := "msg:0000000000000001," + scanID + ",,,0,,1,\n"
		if _, err := ReadCSV(strings.NewReader(header + row)); err == nil {
			t.Errorf("scan_id %q accepted", scanID)
		}
	}
}

func TestWriteFixtureIsValidGo(t *testing.T) {
	examples := []Example{
		{
			MessageKey: "msg:0000000000000001", ScanID: 1,
			CreatedAt: testNow, LabeledAt: testNow,
			Label: 1, LabelSource: LabelSourceAnalyst, Weight: 1,
			Tokens: []string{"a:1", "b:2"},
		},
		{
			MessageKey: "msg:0000000000000002", ScanID: 2,
			CreatedAt: time.Time{}, LabeledAt: time.Time{},
			Label: 0, LabelSource: LabelSourceScan, Weight: 0.5,
		},
	}
	var buf bytes.Buffer
	if err := WriteFixture(&buf, "learning", "fixtureExamples", examples); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "fixture.go", buf.String(), parser.AllErrors); err != nil {
		t.Fatalf("fixture is not valid Go: %v\n%s", err, buf.String())
	}
	for _, want := range []string{"package learning", "var fixtureExamples = []Example{", "LabelSource: \"analyst\"", "time.Time{}"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("fixture missing %q", want)
		}
	}
}
