package db

import "testing"

func TestDMARCSchemaMigration(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	var version SchemaVersion
	if err := gdb.Order("version desc").First(&version).Error; err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if version.Version < 15 {
		t.Fatalf("schema version = %d, want >= 15", version.Version)
	}

	for _, model := range []interface{}{&DMARCAggregateReport{}, &DMARCRecord{}} {
		if !gdb.Migrator().HasTable(model) {
			t.Errorf("missing table for %T", model)
		}
	}
	if !gdb.Migrator().HasColumn(&Scan{}, "DMARCReportCount") {
		t.Error("scans.dmarc_report_count column missing")
	}

	for model, indexes := range map[interface{}][]string{
		&DMARCAggregateReport{}: {"idx_dmarc_report_identity", "idx_dmarc_report_domain_date"},
		&DMARCRecord{}:          {"idx_dmarc_records_source_ip", "idx_dmarc_records_report_id"},
	} {
		for _, index := range indexes {
			if !gdb.Migrator().HasIndex(model, index) {
				t.Errorf("missing index %s on %T", index, model)
			}
		}
	}

	// A second Migrate must be a no-op (versioned migrations are recorded).
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("re-running Migrate: %v", err)
	}
}
