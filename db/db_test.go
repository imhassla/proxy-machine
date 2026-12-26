package db

import (
	"testing"
)

func setupDB(t *testing.T) *DB {
	t.Helper()
	db, err := OpenInMemory()
	if err != nil {
		t.Fatalf("failed to open in-memory database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Init(); err != nil {
		t.Fatalf("failed to initialize database: %v", err)
	}
	return db
}

func TestOldestValidationAcrossTypes(t *testing.T) {
	d := setupDB(t)
	if oldest, err := d.OldestValidation(); err != nil || oldest != "" {
		t.Fatalf("%q %v", oldest, err)
	}
	d.StoreProxy("http", "127.0.0.1:80", 1, "2026-10-28 12:00:00")
	d.StoreProxy("socks5", "127.0.0.1:1080", 1, "2026-10-28 11:00:00")
	if oldest, err := d.OldestValidation(); err != nil || oldest != "2026-10-28 11:00:00" {
		t.Fatalf("%q %v", oldest, err)
	}
}

func TestInitCreatesTables(t *testing.T) {
	db, err := OpenInMemory()
	if err != nil {
		t.Fatalf("failed to open in-memory database: %v", err)
	}
	defer db.Close()

	if err := db.Init(); err != nil {
		t.Fatalf("Init() failed: %v", err)
	}

	tables := []string{"http", "https", "socks4", "socks5"}
	for _, table := range tables {
		var name string
		query := "SELECT name FROM sqlite_master WHERE type='table' AND name=?"
		err := db.conn.QueryRow(query, table).Scan(&name)
		if err != nil {
			t.Errorf("table %s was not created: %v", table, err)
		}
		if name != table {
			t.Errorf("expected table name %s, got %s", table, name)
		}
	}
}

func TestStoreProxy(t *testing.T) {
	db := setupDB(t)

	err := db.StoreProxy("http", "192.168.1.1:8080", 0.123, "2023-01-01T00:00:00Z")
	if err != nil {
		t.Fatalf("StoreProxy() failed: %v", err)
	}

	proxies, err := db.GetProxiesByType("http")
	if err != nil {
		t.Fatalf("GetProxiesByType() failed: %v", err)
	}

	if len(proxies) != 1 {
		t.Fatalf("expected 1 proxy, got %d", len(proxies))
	}

	if proxies[0] != "192.168.1.1:8080" {
		t.Errorf("expected proxy '192.168.1.1:8080', got '%s'", proxies[0])
	}
}

func TestStoreProxyUpdatesExisting(t *testing.T) {
	db := setupDB(t)

	err := db.StoreProxy("https", "10.0.0.1:443", 0.5, "2023-01-01T00:00:00Z")
	if err != nil {
		t.Fatalf("first StoreProxy() failed: %v", err)
	}

	err = db.StoreProxy("https", "10.0.0.1:443", 0.2, "2023-06-01T00:00:00Z")
	if err != nil {
		t.Fatalf("second StoreProxy() failed: %v", err)
	}

	var responseTime float64
	var lastChecked string
	err = db.conn.QueryRow("SELECT response_time, last_checked FROM https WHERE proxy = ?", "10.0.0.1:443").Scan(&responseTime, &lastChecked)
	if err != nil {
		t.Fatalf("failed to query updated proxy: %v", err)
	}

	if responseTime != 0.2 {
		t.Errorf("expected response_time 0.2, got %f", responseTime)
	}

	if lastChecked != "2023-06-01T00:00:00Z" {
		t.Errorf("expected last_checked '2023-06-01T00:00:00Z', got '%s'", lastChecked)
	}
}

func TestStoreProxyInvalidType(t *testing.T) {
	db := setupDB(t)

	err := db.StoreProxy("invalid", "proxy:1234", 0.1, "now")
	if err == nil {
		t.Error("expected error for invalid proxy type, got nil")
	}
}

func TestGetProxiesByType(t *testing.T) {
	db := setupDB(t)

	proxies := []string{"192.168.1.1:8080", "10.0.0.1:8080", "172.16.0.1:8080"}
	for _, p := range proxies {
		if err := db.StoreProxy("http", p, 0.1, "now"); err != nil {
			t.Fatalf("StoreProxy() failed: %v", err)
		}
	}

	// Store a proxy of a different type to ensure filtering works.
	if err := db.StoreProxy("socks5", "10.0.0.2:1080", 0.2, "now"); err != nil {
		t.Fatalf("StoreProxy() failed: %v", err)
	}

	results, err := db.GetProxiesByType("http")
	if err != nil {
		t.Fatalf("GetProxiesByType() failed: %v", err)
	}

	if len(results) != 3 {
		t.Fatalf("expected 3 proxies, got %d", len(results))
	}

	expected := []string{"10.0.0.1:8080", "172.16.0.1:8080", "192.168.1.1:8080"}
	for i, p := range results {
		if p != expected[i] {
			t.Errorf("expected proxy[%d] = '%s', got '%s'", i, expected[i], p)
		}
	}
}

func TestGetProxiesByTypeEmpty(t *testing.T) {
	db := setupDB(t)

	results, err := db.GetProxiesByType("socks4")
	if err != nil {
		t.Fatalf("GetProxiesByType() failed: %v", err)
	}

	if len(results) != 0 {
		t.Errorf("expected 0 proxies, got %d", len(results))
	}
}

func TestGetProxiesByTypeInvalidType(t *testing.T) {
	db := setupDB(t)

	_, err := db.GetProxiesByType("invalid")
	if err == nil {
		t.Error("expected error for invalid proxy type, got nil")
	}
}

func TestPruneStale(t *testing.T) {
	d, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.Init(); err != nil {
		t.Fatal(err)
	}
	if err := d.StoreProxy("http", "1.1.1.1:80", 0.1, "2020-01-01 00:00:00"); err != nil {
		t.Fatal(err)
	}
	if err := d.StoreProxy("http", "2.2.2.2:80", 0.1, "2030-01-01 00:00:00"); err != nil {
		t.Fatal(err)
	}
	n, err := d.PruneStale("2025-01-01 00:00:00")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("pruned %d, want 1 (only the 2020 row)", n)
	}
	got, _ := d.GetProxiesByType("http")
	if len(got) != 1 || got[0] != "2.2.2.2:80" {
		t.Fatalf("after prune got %v, want [2.2.2.2:80]", got)
	}
}

func TestHealthPersistence(t *testing.T) {
	d, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	in := []HealthRow{
		{Addr: "http://1.1.1.1:80", EWMA: 0.42, HasData: true, Fails: 0},
		{Addr: "socks5://2.2.2.2:1080", EWMA: 0, HasData: false, Fails: 3},
	}
	if err := d.SaveHealth(in); err != nil {
		t.Fatal(err)
	}
	got, err := d.LoadHealth()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("loaded %d rows, want 2", len(got))
	}
	m := map[string]HealthRow{}
	for _, r := range got {
		m[r.Addr] = r
	}
	if r := m["http://1.1.1.1:80"]; r.EWMA != 0.42 || !r.HasData || r.Fails != 0 {
		t.Fatalf("row1 round-trip wrong: %+v", r)
	}
	if r := m["socks5://2.2.2.2:1080"]; r.HasData || r.Fails != 3 {
		t.Fatalf("row2 round-trip wrong: %+v", r)
	}
}

func TestPruneDiscoveredOrphans(t *testing.T) {
	d := setupDB(t)
	if err := d.StoreProxy("http", "1.1.1.1:8080", 0.1, "2030-01-01 00:00:00"); err != nil {
		t.Fatal(err)
	}
	// One live attribution (proxy present as http), two orphans: a proxy in no table, and the
	// live proxy attributed under the WRONG type (it's http, not socks5).
	_ = d.RecordDiscovered("http", "1.1.1.1:8080", "t")   // keep
	_ = d.RecordDiscovered("http", "9.9.9.9:8080", "t")   // orphan (not stored)
	_ = d.RecordDiscovered("socks5", "1.1.1.1:8080", "t") // orphan (not in socks5 table)

	n, err := d.PruneDiscoveredOrphans()
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("pruned %d, want 2 (the two orphans)", n)
	}
	if c, _ := d.CountDiscovered(); c != 1 {
		t.Fatalf("CountDiscovered = %d, want 1 (only the live http attribution)", c)
	}
}

func TestQuarantinePersistenceAndExclusion(t *testing.T) {
	d := setupDB(t)
	const addr = "1.2.3.4:8080"
	if err := d.StoreProxy("http", addr, 0.1, "2030-01-01 00:00:00"); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetProxiesByType("http"); len(got) != 1 {
		t.Fatalf("precondition: stored proxy not present: %v", got)
	}

	if err := d.Quarantine("http", addr, "honeypot: plaintext tampered"); err != nil {
		t.Fatal(err)
	}
	// Excluded from everything served (read-time shadowing).
	if got, _ := d.GetProxiesByType("http"); len(got) != 0 {
		t.Fatalf("quarantined proxy still served: %v", got)
	}
	if rows, _ := d.GetProxyRows("http"); len(rows) != 0 {
		t.Fatalf("quarantined proxy still in rows: %v", rows)
	}
	// NON-DELETING: the live row must still PHYSICALLY exist — quarantine shadows it at read
	// time, it does not delete the row (operator rule: never delete anything).
	var liveRows int
	if err := d.conn.QueryRow("SELECT COUNT(*) FROM http WHERE proxy = ?", addr).Scan(&liveRows); err != nil {
		t.Fatal(err)
	}
	if liveRows != 1 {
		t.Fatalf("Quarantine deleted the live row (count=%d); it must shadow, not delete", liveRows)
	}
	if q, err := d.IsQuarantined("http", addr); err != nil || !q {
		t.Fatalf("IsQuarantined = %v, %v; want true, nil", q, err)
	}
	// A different type/addr is NOT quarantined.
	if q, _ := d.IsQuarantined("socks5", addr); q {
		t.Fatal("quarantine leaked across proxy type")
	}
	list, err := d.QuarantinedList()
	if err != nil || len(list) != 1 || list[0].Proxy != addr || list[0].Typ != "http" || list[0].Reason == "" || list[0].Since == "" {
		t.Fatalf("QuarantinedList = %+v, %v", list, err)
	}

	// Cannot be re-added via StoreProxy/StoreProxyTier (silent refuse, not an error).
	if err := d.StoreProxyTier("http", addr, 0.05, "2031-01-01 00:00:00", "elite"); err != nil {
		t.Fatalf("StoreProxyTier should silently refuse, got error: %v", err)
	}
	if got, _ := d.GetProxiesByType("http"); len(got) != 0 {
		t.Fatalf("quarantined proxy was re-added via store: %v", got)
	}

	// ProxyExists treats it as permanently known; RecordDiscovered is a no-op.
	if ex, err := d.ProxyExists("http", addr); err != nil || !ex {
		t.Fatalf("ProxyExists = %v, %v; quarantined proxy must count as existing", ex, err)
	}
	if err := d.EnsureDiscoveredTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordDiscovered("http", addr, "t"); err != nil {
		t.Fatal(err)
	}
	var discovered int
	if err := d.conn.QueryRow("SELECT COUNT(*) FROM _discovered WHERE typ='http' AND proxy=?", addr).Scan(&discovered); err != nil {
		t.Fatal(err)
	}
	if discovered != 0 {
		t.Fatalf("quarantined proxy recorded in _discovered (%d rows)", discovered)
	}

	// Quarantine is FOREVER: PruneStale with a far-future cutoff never removes it.
	if _, err := d.PruneStale("2099-01-01 00:00:00"); err != nil {
		t.Fatal(err)
	}
	if list, _ := d.QuarantinedList(); len(list) != 1 {
		t.Fatalf("PruneStale removed a quarantine entry: %+v", list)
	}
	// Re-quarantine keeps the ORIGINAL reason/since (idempotent).
	if err := d.Quarantine("http", addr, "different reason"); err != nil {
		t.Fatal(err)
	}
	if list, _ := d.QuarantinedList(); len(list) != 1 || list[0].Reason != "honeypot: plaintext tampered" {
		t.Fatalf("re-quarantine changed original record: %+v", list)
	}
}

func TestPruneGeoOrphans(t *testing.T) {
	d := setupDB(t)
	// One live proxy (whose host has geo) and one orphan geo row (no backing proxy), plus an
	// empty marker whose proxy also no longer exists.
	if err := d.StoreProxy("http", "1.1.1.1:80", 0.1, "2030-01-01 00:00:00"); err != nil {
		t.Fatal(err)
	}
	rows := []GeoRow{
		{IP: "1.1.1.1", Country: "US", CountryCode: "US", ASN: "AS1 Live", ISP: "Live"},
		{IP: "9.9.9.9", Country: "DE", CountryCode: "DE", ASN: "AS2 Gone", ISP: "Gone"}, // orphan
		{IP: "10.0.0.1"}, // empty marker for a since-removed proxy
	}
	if err := d.StoreGeo(rows, "2030-01-01 00:00:00"); err != nil {
		t.Fatal(err)
	}
	n, err := d.PruneGeoOrphans()
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("pruned %d geo rows, want 2 (9.9.9.9 + 10.0.0.1)", n)
	}
	// The live proxy's geo survives; a re-prune is a no-op.
	got, err := d.GeoByIPs([]string{"1.1.1.1", "9.9.9.9", "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("after prune GeoByIPs returned %d rows, want 1 (1.1.1.1): %+v", len(got), got)
	}
	if _, ok := got["1.1.1.1"]; !ok {
		t.Fatalf("live proxy geo was pruned; got %+v", got)
	}
	if n2, err := d.PruneGeoOrphans(); err != nil || n2 != 0 {
		t.Fatalf("second prune = (%d, %v), want (0, nil)", n2, err)
	}
}
