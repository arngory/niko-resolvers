package check

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2"
)

// MMDB is a local IP-to-ASN database: DB-IP IP to ASN Lite, or IPinfo Lite (README «ASN databases»). nrcheck never
// downloads one and never asks an online service.
type MMDB struct{ db *maxminddb.Reader }

// OpenMMDB opens a database file.
func OpenMMDB(path string) (*MMDB, error) {
	db, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	return &MMDB{db: db}, nil
}

// Close closes the database.
func (m *MMDB) Close() error { return m.db.Close() }

// Lookup maps an address to its AS.
func (m *MMDB) Lookup(a netip.Addr) (int, string, bool) {
	var r struct {
		// DB-IP ASN Lite (and MaxMind GeoLite2 ASN)
		Num uint   `maxminddb:"autonomous_system_number"`
		Org string `maxminddb:"autonomous_system_organization"`
		// IPinfo Lite
		ASN    string `maxminddb:"asn"`
		ASName string `maxminddb:"as_name"`
	}
	if err := m.db.Lookup(a).Decode(&r); err != nil {
		return 0, "", false
	}
	if r.Num != 0 {
		return int(r.Num), r.Org, true
	}
	if n, err := strconv.Atoi(strings.TrimPrefix(r.ASN, "AS")); err == nil && n > 0 {
		return n, r.ASName, true
	}
	return 0, "", false
}
