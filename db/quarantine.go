package db

import (
	"database/sql"
	"fmt"
	"time"
)

// QuarantineRow is one permanently-excluded proxy: the type/address, the reason it was
// quarantined (honeypot/tamper/leak), and when it happened.
type QuarantineRow struct {
	Typ    string `json:"typ"`
	Proxy  string `json:"proxy"`
	Reason string `json:"reason"`
	Since  string `json:"since"`
}

// ensureQuarantineTable creates the _quarantine table if it does not exist. Init() already
// creates it on every startup; this is a defensive fallback for callers that reach a
// quarantine method on a store that was somehow opened without Init().
func (d *DB) ensureQuarantineTable() error {
	if d.conn == nil {
		return fmt.Errorf("database connection is nil")
	}
	_, err := d.conn.Exec(`CREATE TABLE IF NOT EXISTS _quarantine (
		typ TEXT,
		proxy TEXT,
		reason TEXT,
		since TEXT,
		PRIMARY KEY (typ, proxy)
	)`)
	if err != nil {
		return fmt.Errorf("create quarantine table: %w", err)
	}
	return nil
}

// Quarantine permanently excludes a (type, proxy) — a honeypot/tamper/leak verdict. It is
// FOREVER: there is no TTL and PruneStale never touches the _quarantine table. It is
// NON-DELETING by design (operator rule: never delete any row): it records the quarantine and
// leaves the live per-type row physically in place, permanently SHADOWED. Recording is
// idempotent (the FIRST reason/timestamp is kept). Serving safety is enforced entirely at read
// time — GetProxiesByType/GetProxyRows exclude quarantined rows, StoreProxyTier refuses to
// (re)write them, ProxyExists counts them as known, RecordDiscovered skips them, and candidate
// selection skips them — so a quarantined proxy is never served or re-checked without any
// DELETE ever being issued.
func (d *DB) Quarantine(proxyType, proxy, reason string) error {
	if err := validateProxyType(proxyType); err != nil {
		return err
	}
	if err := d.ensureQuarantineTable(); err != nil {
		return err
	}
	since := time.Now().UTC().Format("2006-01-02 15:04:05")
	if _, err := d.conn.Exec("INSERT OR IGNORE INTO _quarantine (typ, proxy, reason, since) VALUES (?, ?, ?, ?)", proxyType, proxy, reason, since); err != nil {
		return fmt.Errorf("quarantine %s %s: %w", proxyType, proxy, err)
	}
	return nil
}

// IsQuarantined reports whether a (type, proxy) is permanently quarantined.
func (d *DB) IsQuarantined(proxyType, proxy string) (bool, error) {
	if d.conn == nil {
		return false, fmt.Errorf("database connection is nil")
	}
	var one int
	err := d.conn.QueryRow("SELECT 1 FROM _quarantine WHERE typ = ? AND proxy = ? LIMIT 1", proxyType, proxy).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("is quarantined %s %s: %w", proxyType, proxy, err)
	}
	return true, nil
}

// QuarantinedList returns every quarantined proxy, oldest first.
func (d *DB) QuarantinedList() ([]QuarantineRow, error) {
	if d.conn == nil {
		return nil, fmt.Errorf("database connection is nil")
	}
	if err := d.ensureQuarantineTable(); err != nil {
		return nil, err
	}
	rows, err := d.conn.Query("SELECT typ, proxy, reason, since FROM _quarantine ORDER BY since, typ, proxy")
	if err != nil {
		return nil, fmt.Errorf("select quarantine: %w", err)
	}
	defer rows.Close()
	var out []QuarantineRow
	for rows.Next() {
		var r QuarantineRow
		if err := rows.Scan(&r.Typ, &r.Proxy, &r.Reason, &r.Since); err != nil {
			return nil, fmt.Errorf("scan quarantine row: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
