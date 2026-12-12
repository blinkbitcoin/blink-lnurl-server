-- Append-only logs for reporting (Telemetry PRD 2, R17 and R29). Counts are
-- read from these by day; the current-state columns on spark_accounts keep
-- only an account's last mode change and cannot answer "how many on day X".
--
-- Neither table holds a public key, an identifier, an account id or a
-- country: one row per event, with its kind and time only.

-- One row per change of a Spark account's mode: the mode it moved to, how it
-- was set (signup, switch, migration), and when. A write that leaves the mode
-- as it was is not a change and is not logged.
CREATE TABLE spark_mode_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mode TEXT NOT NULL,
    mode_source TEXT NOT NULL,
    changed_at INTEGER NOT NULL
);

CREATE INDEX idx_spark_mode_changes_changed_at ON spark_mode_changes (changed_at);

-- One row per identifier moved between accounts by a server-initiated
-- transfer. kind 'blink_to_spark' is a custodial Lightning address carried
-- over to a Spark account by the guided migration.
CREATE TABLE identifier_transfers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    transferred_at INTEGER NOT NULL
);

CREATE INDEX idx_identifier_transfers_transferred_at ON identifier_transfers (transferred_at);

-- The mode each account holds today is the last change it made: carried over
-- so the log starts with every typed account, dated by its last change.
-- Earlier changes of an account were never kept and cannot be recovered.
-- Transfers are logged from this migration on.
INSERT INTO spark_mode_changes (mode, mode_source, changed_at)
SELECT mode, COALESCE(mode_source, 'signup'), mode_updated_at
FROM spark_accounts
WHERE mode IS NOT NULL AND mode_updated_at IS NOT NULL;
