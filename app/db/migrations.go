package db

import (
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// versionedMigration describes a schema version and an optional data-transform function.
// fn may be nil when AutoMigrate alone is sufficient for that version (additive-only changes).
type versionedMigration struct {
	version int
	note    string
	fn      func(*gorm.DB) error
}

// migrations is the ordered list of all schema versions. New entries are appended here;
// existing entries must never be modified once the version has been deployed.
var migrations = []versionedMigration{
	{1, "initial schema", nil},
	{2, "add nrd_cache table and resolved_url_hits/nrd_hits columns to scans", nil},
	{3, "add html_smuggling_hits and hidden_text_hits columns to scans", nil},
	{4, "add malware_bazaar_hashes table and mb_results column on scans", nil},
	{5, "add scanned_urls column to scans for retrospective scanning", nil},
	{6, "rebuild account_uid as account:mailbox:uid (F-056)", migrateV6AccountUIDMailboxScoped},
	{7, "add source column to scans and backfill_days to accounts", nil},
	{8, "invalidate legacy plaintext bearer sessions before storing token digests", migrateV8InvalidateLegacySessions},
	{9, "add enterprise organizations, connectors, mailboxes, oauth, cursors, subscriptions, queue and dedup ledger", migrateV9EnterpriseFoundation},
	{10, "add enterprise users, RBAC sessions, audit, policy versions, assignments, feedback and notification channels", migrateV10EnterpriseSuite},
	{11, "add totp_last_step to users for TOTP replay protection", nil},
	{12, "add immutable scan origin identity and search indexes", migrateV12OriginIdentity},
	{13, "add audit hash chain, backfill existing entries and install append-only guards", migrateV13AuditChain},
	{14, "add durable sandbox detonation queue and scans.sandbox_results", nil},
	{15, "add DMARC aggregate report tables, scans.dmarc_report_count and indexes", nil},
	{16, "add enterprise audit hash chain and backfill existing entries", migrateV16EnterpriseAuditChain},
	{17, "scope allowlists and daily stats to organizations", migrateV17OrganizationScope},
	{18, "add api_tokens for automation credentials", nil},
	{19, "add campaign clustering tables and indexes", nil},
	{20, "add user reports table for API, add-in and abuse mailbox submissions", nil},
	{21, "add account-takeover events and per-mailbox poll state", nil},
	{22, "add FTS5 full-text search index over scans with sync triggers", migrateV22ScanFTS},
	{23, "add saved searches for reusable scan filters", nil},
	{24, "add case management tables for incident grouping", nil},
	{25, "add body-content search over extracted scan bodies", migrateV25BodyIndex},
	{26, "add SCIM provisioning tokens, groups and user identity indexes", migrateV26SCIM},
	{27, "add users.locale for per-user UI language preference", nil},
	{28, "add end-user self-service action tokens and release requests", nil},
	{29, "add cluster_leases for leader election and singleton work", migrateV29ClusterLeases},
	{30, "add work_leases for fenced account, connector and mailbox ownership", migrateV30WorkLeases},
	{31, "add sse_events for cross-replica dashboard delivery", nil},
	{32, "add auth_flows and rate_limit_buckets for replica-safe ceremonies and login throttling", nil},
	{33, "add detection feedback label lifecycle and confirm legacy rows", migrateV33LearningFeedback},
	{34, "add scans.headless_results for headless browser page analysis", nil},
}

// migrateV10EnterpriseSuite revokes pre-enterprise sessions. AutoMigrate runs
// before versioned migrations and adds sessions.user_id/role with
// DEFAULT 'viewer', so a backfill matching an empty role finds nothing and would
// silently leave legacy sessions looking like viewers while user_id stays 0.
// Those sessions predate named users and can never be re-validated by
// LoadFromDB, so delete them (one forced re-login) rather than trust a
// fabricated role. Sessions that somehow carry a user id have their role
// re-derived from the live user row.
// The bootstrap user itself is created after configuration is loaded because
// its bcrypt hash is supplied through the environment rather than embedded in SQL.
func migrateV10EnterpriseSuite(tx *gorm.DB) error {
	if err := tx.Exec("DELETE FROM sessions WHERE user_id IS NULL OR user_id = 0").Error; err != nil {
		return err
	}
	return tx.Exec(`UPDATE sessions SET role = COALESCE(
		(SELECT role FROM users WHERE users.id = sessions.user_id), role)`).Error
}

// migrateV9EnterpriseFoundation creates a default organization and maps every
// existing IMAP account into the provider-neutral connector/mailbox model. The
// legacy account rows remain the source of IMAP credentials for compatibility.
func migrateV9EnterpriseFoundation(tx *gorm.DB) error {
	org := Organization{Slug: "default", Name: "Default Organization", Enabled: true}
	if err := tx.Where("slug = ?", org.Slug).FirstOrCreate(&org).Error; err != nil {
		return fmt.Errorf("create default organization: %w", err)
	}

	var accounts []Account
	if err := tx.Find(&accounts).Error; err != nil {
		return fmt.Errorf("load legacy accounts: %w", err)
	}
	for _, account := range accounts {
		connector := Connector{
			OrganizationID: org.ID,
			Provider:       "imap",
			Name:           account.Name,
			Mode:           "legacy",
			Enabled:        true,
			Status:         "active",
		}
		if err := tx.Where("organization_id = ? AND provider = ? AND name = ?", org.ID, "imap", account.Name).
			FirstOrCreate(&connector).Error; err != nil {
			return fmt.Errorf("create connector %q: %w", account.Name, err)
		}
		mailbox := ManagedMailbox{
			OrganizationID:     org.ID,
			ConnectorID:        connector.ID,
			ExternalID:         account.Name,
			Address:            account.User,
			InboxFolderID:      account.Mailbox,
			QuarantineFolderID: account.Quarantine,
			Enabled:            true,
		}
		if err := tx.Where("connector_id = ? AND external_id = ?", connector.ID, account.Name).
			FirstOrCreate(&mailbox).Error; err != nil {
			return fmt.Errorf("create mailbox %q: %w", account.Name, err)
		}
		if err := tx.Model(&Scan{}).Where("account_name = ?", account.Name).Updates(map[string]any{
			"organization_id":     org.ID,
			"connector_id":        connector.ID,
			"mailbox_id":          mailbox.ID,
			"provider":            "imap",
			"provider_message_id": gorm.Expr("CAST(imap_uid AS TEXT)"),
			"provider_folder_id":  gorm.Expr("imap_mailbox"),
		}).Error; err != nil {
			return fmt.Errorf("migrate scans for account %q: %w", account.Name, err)
		}
	}
	return nil
}

// migrateV8InvalidateLegacySessions deliberately expires sessions created by
// older releases because the legacy sessions.token column stored a reusable
// bearer token. New releases keep the same physical column for compatibility
// but store SHA-256(token) instead. Existing values cannot be distinguished
// safely from digests because both are 64 hex characters, so invalidation is
// the secure migration.
func migrateV8InvalidateLegacySessions(tx *gorm.DB) error {
	return tx.Exec("DELETE FROM sessions").Error
}

// migrateV6AccountUIDMailboxScoped rewrites existing scans.account_uid from the
// old "account:uid" format to the mailbox-scoped "account:mailbox:uid" format so
// post-upgrade dedup lookups still match (F-056). COALESCE guards against NULL
// imap_mailbox (NULL concatenation would otherwise null the whole value).
// Idempotent: recomputed purely from the stable account_name/imap_mailbox/imap_uid
// columns, so re-running yields the same result.
func migrateV6AccountUIDMailboxScoped(tx *gorm.DB) error {
	return tx.Exec(
		"UPDATE scans SET account_uid = account_name || ':' || COALESCE(imap_mailbox,'') || ':' || imap_uid",
	).Error
}

// migrateV12OriginIdentity snapshots the current provider identity into the
// immutable origin_* columns for scans created before those columns existed.
// For messages already moved to quarantine the original INBOX identity was
// overwritten by older releases and cannot be recovered; this backfill at
// least keeps origin and current location consistent for existing rows, while
// BeforeCreate records the true first-seen identity from now on.
// Idempotent: only rows without an origin identity are touched.
func migrateV12OriginIdentity(tx *gorm.DB) error {
	return tx.Exec(`UPDATE scans SET
		origin_account_uid = COALESCE(account_uid, ''),
		origin_imap_uid = COALESCE(imap_uid, 0),
		origin_imap_mailbox = COALESCE(imap_mailbox, ''),
		origin_provider_folder_id = COALESCE(provider_folder_id, ''),
		origin_provider_message_id = COALESCE(provider_message_id, '')
		WHERE COALESCE(origin_account_uid, '') = ''`).Error
}

// migrateV13AuditChain assigns every existing audit row to its scan's
// organization and seals it into the per-organization hash chain. It is
// idempotent: hashes are recomputed purely from the stored row fields, so a
// retry after a crash yields the same chain. The append-only triggers (which
// would reject these backfill updates) are dropped here and reinstalled by
// installAuditGuards after all migrations have run.
func migrateV13AuditChain(tx *gorm.DB) error {
	if err := DialectOf(tx).AuditGuards().Drop(tx); err != nil {
		return err
	}
	// Ownership first: a scan's organization is authoritative for its events.
	if err := tx.Exec(`UPDATE audit_logs SET organization_id = COALESCE(
		(SELECT organization_id FROM scans WHERE scans.id = audit_logs.scan_id), 0)
		WHERE organization_id = 0 AND scan_id <> 0`).Error; err != nil {
		return fmt.Errorf("backfill audit organization: %w", err)
	}

	var rows []AuditLog
	if err := tx.Order("id ASC").Find(&rows).Error; err != nil {
		return fmt.Errorf("load audit rows: %w", err)
	}
	heads := make(map[uint]string)
	for i := range rows {
		row := &rows[i]
		prev := heads[row.OrganizationID]
		hash, err := ComputeAuditEntryHash(row, prev)
		if err != nil {
			return err
		}
		if err := tx.Model(&AuditLog{}).Where("id = ?", row.ID).
			Updates(map[string]any{"prev_hash": prev, "entry_hash": hash}).Error; err != nil {
			return fmt.Errorf("seal audit row %d: %w", row.ID, err)
		}
		heads[row.OrganizationID] = hash
	}
	return nil
}

// migrateV16EnterpriseAuditChain seals every existing enterprise audit row into
// its per-organization hash chain, mirroring migrateV13AuditChain. It is
// idempotent: hashes are recomputed purely from stored row fields, and the
// canonical encoder normalizes NULL Details to {}, so a retry after a crash
// yields the same chain. The append-only triggers (which would reject these
// backfill updates) are dropped here and reinstalled by installAuditGuards
// after all migrations have run.
func migrateV16EnterpriseAuditChain(tx *gorm.DB) error {
	if err := DialectOf(tx).AuditGuards().Drop(tx); err != nil {
		return err
	}
	var rows []EnterpriseAuditLog
	if err := tx.Order("id ASC").Find(&rows).Error; err != nil {
		return fmt.Errorf("load enterprise audit rows: %w", err)
	}
	heads := make(map[uint]string)
	for i := range rows {
		row := &rows[i]
		prev := heads[row.OrganizationID]
		hash, err := ComputeEnterpriseAuditEntryHash(row, prev)
		if err != nil {
			return err
		}
		if err := tx.Model(&EnterpriseAuditLog{}).Where("id = ?", row.ID).
			Updates(map[string]any{"prev_hash": prev, "entry_hash": hash}).Error; err != nil {
			return fmt.Errorf("seal enterprise audit row %d: %w", row.ID, err)
		}
		heads[row.OrganizationID] = hash
	}
	return nil
}

// migrateV17OrganizationScope assigns the previously global allow/block lists
// and daily statistics to an organization. Pre-enterprise rows belong to the
// first organization; a deployment with no organization yet keeps them in
// organization 0, the legacy single-tenant owner.
//
// daily_stats used date as its primary key, so AutoMigrate can only add the
// organization_id column; the table is rebuilt here with (organization_id, date)
// as the primary key so every organization keeps its own row per day.
func migrateV17OrganizationScope(tx *gorm.DB) error {
	var orgID uint
	if err := tx.Model(&Organization{}).Order("id ASC").Limit(1).Pluck("id", &orgID).Error; err != nil {
		return fmt.Errorf("find first organization: %w", err)
	}

	if IsPostgres(tx) {
		// Postgres can alter a primary key in place, so the table rebuild that
		// SQLite needs is replaced by a constraint swap.
		if err := migrateDailyStatsOrganizationPostgres(tx, orgID); err != nil {
			return err
		}
	} else if err := rebuildDailyStatsForOrganization(tx, orgID); err != nil {
		return err
	}

	// AutoMigrate creates the new composite unique indexes but never drops the
	// old global ones, which would still forbid the same entry in two orgs.
	for _, index := range []string{"idx_whitelists_entry", "idx_blocklists_entry"} {
		if err := tx.Exec("DROP INDEX IF EXISTS " + index).Error; err != nil {
			return fmt.Errorf("drop legacy index %s: %w", index, err)
		}
	}
	for _, stmt := range []string{
		"CREATE UNIQUE INDEX IF NOT EXISTS idx_org_whitelist_entry ON whitelists(organization_id, entry)",
		"CREATE UNIQUE INDEX IF NOT EXISTS idx_org_blocklist_entry ON blocklists(organization_id, entry)",
	} {
		if err := tx.Exec(stmt).Error; err != nil {
			return fmt.Errorf("create organization unique index: %w", err)
		}
	}

	for _, model := range []interface{}{&Whitelist{}, &Blocklist{}} {
		if err := tx.Model(model).
			Where("organization_id IS NULL OR organization_id = 0").
			Update("organization_id", orgID).Error; err != nil {
			return fmt.Errorf("backfill %T organization: %w", model, err)
		}
	}
	return nil
}

// rebuildDailyStatsForOrganization recreates daily_stats with the composite
// (organization_id, date) primary key. SQLite cannot alter a primary key, and
// the old date-only key can hold just one row per day across all organizations.
func rebuildDailyStatsForOrganization(tx *gorm.DB, orgID uint) error {
	const legacy = "daily_stats_legacy"
	if tx.Migrator().HasTable(legacy) {
		if err := tx.Migrator().DropTable(legacy); err != nil {
			return fmt.Errorf("drop stale %s: %w", legacy, err)
		}
	}
	if err := tx.Migrator().RenameTable("daily_stats", legacy); err != nil {
		return fmt.Errorf("rename daily_stats: %w", err)
	}
	// AutoMigrate already created this index on the old table before versioned
	// migrations ran. Index names are global in SQLite, so it must be dropped
	// before the recreated table can have its own.
	if err := tx.Exec("DROP INDEX IF EXISTS idx_daily_stats_organization_id").Error; err != nil {
		return fmt.Errorf("drop daily stats organization index: %w", err)
	}
	if err := tx.AutoMigrate(&DailyStat{}); err != nil {
		return fmt.Errorf("recreate daily_stats: %w", err)
	}
	// Preserve an organization already assigned (e.g. a rerun after a manual
	// repair); everything else falls into the backfilled organization.
	if err := tx.Exec(`INSERT INTO daily_stats
		(organization_id, date, total, clean, spam, phish, malware, suspicious, released, deleted, learned_ham, learned_spam)
		SELECT CASE WHEN organization_id <> 0 THEN organization_id ELSE ? END,
			date, total, clean, spam, phish, malware, suspicious, released, deleted, learned_ham, learned_spam
		FROM daily_stats_legacy`, orgID).Error; err != nil {
		return fmt.Errorf("copy daily stats: %w", err)
	}
	if err := tx.Migrator().DropTable(legacy); err != nil {
		return fmt.Errorf("drop %s: %w", legacy, err)
	}
	return nil
}

// migrateDailyStatsOrganizationPostgres is the Postgres counterpart of
// rebuildDailyStatsForOrganization. Postgres can swap a primary key in place,
// so the table is not rebuilt; legacy rows are merged into the first
// organization and same-day counts are summed instead of overwritten.
func migrateDailyStatsOrganizationPostgres(tx *gorm.DB, orgID uint) error {
	if err := tx.Exec("UPDATE daily_stats SET organization_id = 0 WHERE organization_id IS NULL").Error; err != nil {
		return fmt.Errorf("normalize daily stats organization: %w", err)
	}
	// AutoMigrate already creates the composite key on a fresh Postgres
	// schema; re-assert it so a database created by an earlier schema (with a
	// date-only key) converges too.
	if err := tx.Exec("ALTER TABLE daily_stats DROP CONSTRAINT IF EXISTS daily_stats_pkey").Error; err != nil {
		return fmt.Errorf("drop daily stats primary key: %w", err)
	}
	if err := tx.Exec("ALTER TABLE daily_stats ADD CONSTRAINT daily_stats_pkey PRIMARY KEY (organization_id, date)").Error; err != nil {
		return fmt.Errorf("recreate daily stats primary key: %w", err)
	}
	if orgID == 0 {
		return nil
	}
	if err := tx.Exec(`INSERT INTO daily_stats
		(organization_id, date, total, clean, spam, phish, malware, suspicious, released, deleted, learned_ham, learned_spam)
		SELECT ?, date, total, clean, spam, phish, malware, suspicious, released, deleted, learned_ham, learned_spam
		FROM daily_stats WHERE organization_id = 0
		ON CONFLICT (organization_id, date) DO UPDATE SET
			total = daily_stats.total + EXCLUDED.total,
			clean = daily_stats.clean + EXCLUDED.clean,
			spam = daily_stats.spam + EXCLUDED.spam,
			phish = daily_stats.phish + EXCLUDED.phish,
			malware = daily_stats.malware + EXCLUDED.malware,
			suspicious = daily_stats.suspicious + EXCLUDED.suspicious,
			released = daily_stats.released + EXCLUDED.released,
			deleted = daily_stats.deleted + EXCLUDED.deleted,
			learned_ham = daily_stats.learned_ham + EXCLUDED.learned_ham,
			learned_spam = daily_stats.learned_spam + EXCLUDED.learned_spam`, orgID).Error; err != nil {
		return fmt.Errorf("merge legacy daily stats: %w", err)
	}
	if err := tx.Exec("DELETE FROM daily_stats WHERE organization_id = 0").Error; err != nil {
		return fmt.Errorf("drop legacy daily stats: %w", err)
	}
	return nil
}

// migrateV22ScanFTS installs the dialect's full-text index and backfills every
// existing scan. On SQLite that is FTS5 (a compile-time option; without it the
// migration is a no-op and free-text search keeps using the LIKE fallback), on
// Postgres the tsvector column with its GIN index and trigger.
func migrateV22ScanFTS(tx *gorm.DB) error {
	return DialectOf(tx).Search().Ensure(tx)
}

// migrateV25BodyIndex installs the dialect's body-content search index over
// scan_bodies. The table itself is created by AutoMigrate before versioned
// migrations run; on SQLite this is the external-content FTS5 table with its
// sync triggers, on Postgres the tsvector column with its trigger and GIN
// index. Safe to re-run: every step is idempotent.
func migrateV25BodyIndex(tx *gorm.DB) error {
	return DialectOf(tx).Search().EnsureBody(tx)
}

// migrateV26SCIM adds the identity uniqueness SCIM provisioning relies on:
// a user's IdP externalId is unique within an organization, and so is a
// group's. Both are partial unique indexes because empty external IDs are
// common (locally created users, IdPs that omit the attribute) and must not
// collide with each other. Idempotent: CREATE INDEX IF NOT EXISTS.
func migrateV26SCIM(tx *gorm.DB) error {
	for _, stmt := range []string{
		"CREATE UNIQUE INDEX IF NOT EXISTS idx_users_org_external_id ON users(organization_id, external_id) WHERE external_id <> ''",
		"CREATE UNIQUE INDEX IF NOT EXISTS idx_scim_groups_org_external_id ON scim_groups(organization_id, external_id) WHERE external_id <> ''",
	} {
		if err := tx.Exec(stmt).Error; err != nil {
			return fmt.Errorf("create SCIM identity index: %w", err)
		}
	}
	return nil
}

// migrateV29ClusterLeases creates the small lease table behind leader
// election. It is not a GORM model: only leader.go touches it, and its epoch is
// bumped with a single UPDATE ... RETURNING under the advisory lock. The other
// singleton-work tables (maintenance_runs, key_rotation_state) are created by
// AutoMigrate from their models. Idempotent: CREATE TABLE IF NOT EXISTS.
func migrateV29ClusterLeases(tx *gorm.DB) error {
	if err := tx.Exec(`CREATE TABLE IF NOT EXISTS cluster_leases (
		"key" TEXT PRIMARY KEY,
		epoch BIGINT NOT NULL DEFAULT 0,
		holder TEXT NOT NULL DEFAULT '',
		expires_at TIMESTAMP
	)`).Error; err != nil {
		return fmt.Errorf("create cluster_leases: %w", err)
	}
	return nil
}

// migrateV30WorkLeases records the work_leases table in the version history.
// AutoMigrate creates it from the WorkLease model before versioned migrations
// run, so this is idempotent and only guarantees the row exists (and the
// expires_at/owner indexes) on databases created by an earlier binary.
func migrateV30WorkLeases(tx *gorm.DB) error {
	if err := tx.AutoMigrate(&WorkLease{}); err != nil {
		return fmt.Errorf("create work_leases: %w", err)
	}
	return nil
}

// Migrate runs GORM AutoMigrate for all models (additive-only, safe on every startup),
// then applies any versioned migrations that have not yet been recorded in SchemaVersion.
// This replaces the standalone seedSchemaVersion call in main.go.
//
// On Postgres a session advisory lock serializes concurrent instances for the
// whole run, so two replicas starting together cannot race AutoMigrate or apply
// the same version twice. SQLite's lock is a no-op (one embedded file, one
// process-wide write mutex).
func (d *DB) Migrate() error {
	release, err := d.lockForMigration()
	if err != nil {
		return err
	}
	defer release() //nolint:errcheck

	models := []interface{}{
		&SchemaVersion{},
		&Scan{},
		&IPReputationCache{},
		&VTHashCache{},
		&FeedMeta{},
		&Session{},
		&APIToken{},
		&WebAuthnCredential{},
		&AuditLog{},
		&Whitelist{},
		&Blocklist{},
		&DailyStat{},
		&AppSetting{},
		&Account{},
		&Organization{},
		&Connector{},
		&ManagedMailbox{},
		&OAuthCredential{},
		&SyncCursor{},
		&ProviderSubscription{},
		&IngestionEvent{},
		&MessageReceipt{},
		&SandboxJob{},
		&ConnectorHealth{},
		&User{},
		&EnterpriseAuditLog{},
		&PolicySet{},
		&PolicyAssignment{},
		&DetectionFeedback{},
		&NotificationChannel{},
		&CustomFeedEntry{},
		&NRDCache{},
		&MalwareBazaarHash{},
		&DMARCAggregateReport{},
		&DMARCRecord{},
		&Campaign{},
		&CampaignMember{},
		&UserReport{},
		&ATOEvent{},
		&ATOPollState{},
		&SavedSearch{},
		&Case{},
		&CaseLink{},
		&CaseNote{},
		&CaseTag{},
		&ScanBody{},
		&SCIMToken{},
		&SCIMGroup{},
		&SCIMGroupMember{},
		&UserActionToken{},
		&ReleaseRequest{},
		&EMLUpload{},
		&MaintenanceRun{},
		&KeyRotationState{},
		&WorkLease{},
		&SSEEvent{},
		&AuthFlow{},
		&RateLimitBucket{},
	}
	for _, m := range models {
		if err := d.AutoMigrate(m); err != nil {
			return fmt.Errorf("automigrate %T: %w", m, err)
		}
	}

	// Determine the highest version already applied. A real read error must
	// abort the upgrade: treating it as version 0 would re-run destructive
	// migrations (v6/v8/v9) against an already-migrated database.
	currentVersion, err := currentSchemaVersion(d.DB)
	if err != nil {
		return err
	}

	for _, m := range migrations {
		if m.version <= currentVersion {
			continue
		}
		// Apply the data transform and its schema-version marker in the same
		// serialized transaction. A crash can therefore never leave a partially
		// applied enterprise ownership migration recorded as complete.
		if err := d.Write(func(tx *gorm.DB) error {
			// Backfills run over the whole database; the per-connection
			// statement timeout that protects request traffic must not abort
			// them halfway through (they are transactional, but a retry is
			// expensive on large installs).
			if IsPostgres(tx) {
				if err := tx.Exec("SET LOCAL statement_timeout = 0").Error; err != nil {
					return err
				}
			}
			if m.fn != nil {
				if err := m.fn(tx); err != nil {
					return err
				}
			}
			return tx.Save(&SchemaVersion{
				Version:   m.version,
				AppliedAt: time.Now(),
				Note:      m.note,
			}).Error
		}); err != nil {
			return fmt.Errorf("migration v%d (%s): %w", m.version, m.note, err)
		}
		currentVersion = m.version
	}

	// Reinstall idempotently on every start: a SQLite table rebuild during
	// AutoMigrate drops triggers attached to the old table, and a Postgres
	// restore may be missing them.
	if err := d.dialect.AuditGuards().Install(d.DB); err != nil {
		return err
	}
	// Same reasoning for the search index/triggers; also creates it when a
	// previous run used a SQLite build without FTS5 and this one has it.
	if err := d.dialect.Search().Ensure(d.DB); err != nil {
		return err
	}
	// Body-content index and triggers need the same reinstall: AutoMigrate may
	// rebuild scan_bodies on SQLite and drop its triggers.
	if err := d.dialect.Search().EnsureBody(d.DB); err != nil {
		return err
	}
	return nil
}

// lockForMigration acquires the migration session lock. Postgres blocks other
// instances until the first one finishes (bounded wait), SQLite returns a no-op.
func (d *DB) lockForMigration() (func() error, error) {
	deadline := time.Now().Add(2 * time.Minute)
	for {
		release, locked, err := d.dialect.TryLockSession(d.DB, "mailhook:migrate")
		if err != nil {
			return nil, fmt.Errorf("migration lock: %w", err)
		}
		if locked {
			return release, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("timed out waiting for another instance to finish migrating")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// currentSchemaVersion returns the highest applied migration version. An empty
// schema_versions table means 0 (fresh database); any other read error is
// returned so Migrate can abort instead of assuming a fresh database.
func currentSchemaVersion(gdb *gorm.DB) (int, error) {
	var current SchemaVersion
	err := gdb.Order("version desc").First(&current).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	return current.Version, nil
}
