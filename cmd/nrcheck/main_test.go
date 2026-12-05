package main

import (
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// planOf runs check's flags and plan, with no network, over the repository's lists.
func planOf(t *testing.T, extra ...string) (int, error) {
	t.Helper()
	args := append([]string{"-root", "../..", "-country", "ru", "-vantage-kind", "mobile", "-vantage-label", "test",
		"-o", filepath.Join(t.TempDir(), "run.jsonl")}, extra...)
	o, err := checkFlags(args)
	if err != nil {
		return 0, err
	}
	cfg, _, err := plan(o, time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC))
	return len(cfg.Targets), err
}

func TestPlanRefuses(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	os.WriteFile(key, []byte(base64.RawURLEncoding.EncodeToString(make([]byte, 32))), 0o600)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-addr", "192.0.2.0/24"}, "no subnet"},
		{[]string{"-addr", "192.0.2.1-192.0.2.9"}, "no subnet, range"},
		{[]string{"-addr", "dns.example.test"}, "not an IP address"},
		{[]string{"-addr", "127.0.0.1"}, "not a resolver's address"},
		{[]string{"-addr", "192.0.2.1", "-addr", "192.0.2.2", "-addr", "192.0.2.3", "-addr", "192.0.2.4", "-addr", "192.0.2.5"}, "not a scanner"},
		{[]string{"-gap", "500ms"}, "at least 1s"},
		{[]string{"-per-endpoint", "20"}, "1 to 12"},
		{[]string{"-interval", "5s"}, "at least 30s"},
		{[]string{"-include-draft"}, "only the drafts named by -id"},
		{[]string{"-id", "d-91-240-86-14"}, "need -include-draft"},
		{[]string{"-id", "nope"}, "no such entry"},
		{[]string{"-probe-key-file", key}, "needs -zone"},
		{[]string{"-transport", "doq"}, "not one of"},
		{[]string{"-vantage-operator", "my box 203.0.113.9"}, "no address"},
		{[]string{"-exit", "full"}, "ip, asn or none"},
		{[]string{"192.0.2.1"}, "unexpected arguments"},
	} {
		if _, err := planOf(t, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: err %v, want %q", tc.args, err, tc.want)
		}
	}
	bad := []string{"-root", "../..", "-country", "ru", "-vantage-kind", "mobile", "-vantage-label", "Not A Label"}
	if o, err := checkFlags(bad); err == nil {
		if _, _, err := plan(o, time.Now()); err == nil {
			t.Error("a bad label passed")
		}
	}
}

func TestPlanTakes(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	os.WriteFile(key, []byte(base64.RawURLEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600)
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"-addr", "192.0.2.1"}, 1},                      // -addr alone: that address only
		{[]string{"-addr", "10.0.0.1:5353", "-id", "nsdi"}, 2},   // a private address is taken, with an entry
		{[]string{"-id", "nsdi,google"}, 2},                      // across the country's list and global
		{[]string{"-include-draft", "-id", "d-91-240-86-14"}, 1}, // a draft by its id
		{[]string{"-no-global", "-transport", "doh", "-id", "yandex-basic"}, 1},
		{[]string{"-zone", "t.example.test", "-probe-key-file", key, "-id", "nsdi"}, 1},
		{[]string{"-gap", "2s", "-per-endpoint", "5", "-interval", "1m", "-id", "nsdi"}, 1}, // slower is fine
	} {
		n, err := planOf(t, tc.args...)
		if err != nil || n != tc.want {
			t.Errorf("%v: %d targets, %v; want %d", tc.args, n, err, tc.want)
		}
	}
	// no -id: the country's list and global, never the drafts
	n, err := planOf(t)
	if err != nil || n < 10 {
		t.Errorf("the whole list: %d targets, %v", n, err)
	}
}

func TestPlanKeepsKeyAndZoneOutOfHeader(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	raw := make([]byte, 32)
	raw[5] = 9
	enc := base64.RawURLEncoding.EncodeToString(raw)
	os.WriteFile(key, []byte(enc), 0o600)
	o, _ := checkFlags([]string{"-root", "../..", "-country", "ru", "-vantage-kind", "wired", "-vantage-label", "x",
		"-zone", "t.secret.test", "-probe-key-file", key, "-id", "nsdi", "-o", filepath.Join(t.TempDir(), "r.jsonl")})
	cfg, _, err := plan(o, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.Header
	if !h.Options.Zone || !h.Options.Probe {
		t.Error("the header does not say a zone and a probe were used")
	}
	s := strings.Join([]string{h.Vantage.Operator, h.Vantage.Label, h.Options.Liveness}, " ")
	if strings.Contains(s, "secret") || strings.Contains(s, enc) {
		t.Error("the zone or the key is in the header")
	}
}

func TestOutputExists(t *testing.T) {
	out := filepath.Join(t.TempDir(), "run.jsonl")
	os.WriteFile(out, nil, 0o644)
	o, _ := checkFlags([]string{"-root", "../..", "-country", "ru", "-vantage-kind", "wired", "-vantage-label", "x", "-o", out})
	if _, _, err := plan(o, time.Now()); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("an existing file is not kept: %v", err)
	}
}

func TestAuthorship(t *testing.T) {
	reg := filepath.Join(t.TempDir(), "vantages.yaml")
	os.WriteFile(reg, []byte(`
- {label: proj-1, country: ru, kind: hosting, contributor: project, github: The-Owner}
- {label: alice-mts, country: ru, kind: mobile, contributor: alice, github: alice-gh, asn: 64501}
`), 0o644)
	run := func(author string, files ...string) error {
		args := append([]string{"-base", reg, "-author", author, "-owner", "the-owner", "--"}, files...)
		return cmdAuthorship(args, io.Discard)
	}
	for _, tc := range []struct {
		name, author string
		files        []string
		ok           bool
	}{
		{"wrong author, registered label", "mallory", []string{"measurements/ru/2026-12-05-alice-mts.tunnel.yaml"}, false},
		{"wrong author, a run's summary", "mallory", []string{"measurements/ru/2026-12-05-alice-mts.md"}, false},
		{"wrong author, project label", "alice-gh", []string{"measurements/ru/2026-12-05-proj-1.jsonl"}, false},
		{"right author", "alice-gh", []string{"measurements/ru/2026-12-05-alice-mts.jsonl", "measurements/ru/2026-12-05-alice-mts.md"}, true},
		{"right author, other case", "ALICE-GH", []string{"measurements/ru/2026-12-05-alice-mts.tunnel.yaml"}, true},
		{"the owner, project label", "the-owner", []string{"measurements/kz/2026-12-05-proj-1.tunnel.yaml"}, true},
		{"unregistered label, anyone", "mallory", []string{"measurements/ru/2026-12-05-eve.tunnel.yaml", "countries/ru/resolvers.yaml"}, true},
		{"registry by a non-owner", "alice-gh", []string{"data/vantages.yaml"}, false},
		{"registry by the owner", "The-Owner", []string{"data/vantages.yaml"}, true},
		{"a path written otherwise", "mallory", []string{"./measurements/ru/../ru/2026-12-05-alice-mts.jsonl"}, false},
	} {
		if err := run(tc.author, tc.files...); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// a file named like a flag after -- is a file, not a flag
	if err := run("mallory", "-author=alice-gh", "measurements/ru/2026-12-05-alice-mts.jsonl"); err == nil {
		t.Error("a file named like a flag changed the author")
	}
	// an empty base registry: nothing is registered
	empty := filepath.Join(t.TempDir(), "empty.yaml")
	os.WriteFile(empty, nil, 0o644)
	if err := cmdAuthorship([]string{"-base", empty, "-author", "x", "-owner", "y", "--", "measurements/ru/2026-12-05-alice-mts.jsonl"}, io.Discard); err != nil {
		t.Errorf("empty registry: %v", err)
	}
}
