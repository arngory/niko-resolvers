// Package validate checks a checkout: the lists against their schema, and every run under measurements/ against the
// results' format, the lists, its file name and its summary, and for addresses where none belongs. No network.
package validate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/arngory/niko-resolvers/internal/check"
	"github.com/arngory/niko-resolvers/internal/lists"
	"github.com/arngory/niko-resolvers/internal/record"
)

// Repo validates everything under root.
func Repo(root string) error {
	var errs []error
	repo, err := lists.Load(root)
	if err != nil {
		errs = append(errs, err)
	}
	if repo == nil {
		return errors.Join(errs...)
	}
	mroot := filepath.Join(root, "measurements")
	entries, err := os.ReadDir(mroot)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	// the earliest measurement file of each label, for the registry's since
	earliest := map[string]string{}
	for _, d := range entries {
		if !d.IsDir() {
			if d.Name() != "README.md" {
				errs = append(errs, fmt.Errorf("measurements/%s: only README.md and country directories here", d.Name()))
			}
			continue
		}
		if !slices.Contains(lists.Countries, d.Name()) {
			errs = append(errs, fmt.Errorf("measurements/%s: not a country of the lists", d.Name()))
			continue
		}
		files, _ := os.ReadDir(filepath.Join(mroot, d.Name()))
		for _, f := range files {
			path := filepath.Join(mroot, d.Name(), f.Name())
			if date, label, ok := record.SplitName(f.Name()); ok && (earliest[label] == "" || date < earliest[label]) {
				earliest[label] = date
			}
			switch {
			case strings.HasSuffix(f.Name(), ".jsonl"):
				if err := Measurement(repo, d.Name(), path); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", path, err))
				}
			case strings.HasSuffix(f.Name(), record.TunnelSuffix):
				if err := Tunnel(repo, d.Name(), path); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", path, err))
				}
			case strings.HasSuffix(f.Name(), ".md"):
				if _, err := os.Stat(strings.TrimSuffix(path, ".md") + ".jsonl"); err != nil {
					errs = append(errs, fmt.Errorf("%s: a summary with no .jsonl", path))
				}
			default:
				errs = append(errs, fmt.Errorf("%s: only <date>-<label>.jsonl, its .md and <date>-<label>%s here", path, record.TunnelSuffix))
			}
		}
	}
	// a label is registered fresh: one that already has files dated before its registration would make them count
	// for whoever filed them (docs/RELEASES.md «Outside contributions»)
	for _, label := range slices.Sorted(maps.Keys(repo.Vantages)) {
		if d := earliest[label]; d != "" && d < repo.Vantages[label].Since {
			errs = append(errs, fmt.Errorf("data/vantages.yaml: %s has measurements dated %s, before its since %s: register a fresh label",
				label, d, repo.Vantages[label].Since))
		}
	}
	return errors.Join(errs...)
}

// Measurement checks one run file of country cc.
func Measurement(repo *lists.Repo, cc, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var errs []error
	if err := Private(b); err != nil {
		errs = append(errs, err)
	}
	run, err := record.Parse(bytes.NewReader(b))
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	errs = append(errs, run.Check()...)
	h := run.Header
	errs = append(errs, projectVantage(repo, h.Vantage)...)
	if h.Vantage.Country != cc {
		errs = append(errs, fmt.Errorf("vantage country %q in measurements/%s", h.Vantage.Country, cc))
	}
	if want := h.Date + "-" + h.Vantage.Label + ".jsonl"; filepath.Base(path) != want {
		errs = append(errs, fmt.Errorf("the file's name must be %s (the header's date and label)", want))
	}
	for i, r := range run.Results {
		if err := known(repo, r.List, r.ID, r.Endpoint); err != nil {
			errs = append(errs, fmt.Errorf("result %d: %w", i+1, err))
		}
	}
	for i, e := range run.Endpoints {
		if err := known(repo, e.List, e.ID, e.Endpoint); err != nil {
			errs = append(errs, fmt.Errorf("endpoint %d: %w", i+1, err))
		}
	}
	md, err := os.ReadFile(strings.TrimSuffix(path, ".jsonl") + ".md")
	if err != nil {
		errs = append(errs, errors.New("no summary: run nrcheck summarize on it"))
	} else if string(md) != record.Summary(run) {
		errs = append(errs, errors.New("the summary differs from what nrcheck summarize writes for it"))
	}
	return errors.Join(errs...)
}

// Tunnel checks one tunnel file of country cc: its format, its name, that every session names an entry and endpoint
// of the curated lists, that no address is in it but an endpoint's, and that its vantage is the run's of the same
// date and label, if there is one.
func Tunnel(repo *lists.Repo, cc, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	t, err := record.ParseTunnel(b)
	if err != nil {
		return err
	}
	errs := t.Check()
	v := t.Vantage
	errs = append(errs, projectVantage(repo, v)...)
	if v.Country != cc {
		errs = append(errs, fmt.Errorf("vantage country %q in measurements/%s", v.Country, cc))
	}
	if want := t.Date + "-" + v.Label + record.TunnelSuffix; filepath.Base(path) != want {
		errs = append(errs, fmt.Errorf("the file's name must be %s (its date and label)", want))
	}
	for _, s := range []string{v.Label, v.Operator} {
		if len(lists.FindAddrs(s)) > 0 {
			errs = append(errs, errors.New("an address in the vantage: no address of the submitter goes in a measurement"))
		}
	}
	all := map[string]bool{"udp": true, "tcp": true, "dot": true, "doh": true}
	for i, s := range t.Sessions {
		if len(lists.FindAddrs(s.Note)) > 0 {
			errs = append(errs, fmt.Errorf("session %d: an address in the note", i+1))
		}
		list, id, _ := strings.Cut(s.Entry, "/")
		r, ok := repo.Find(list, id)
		if !ok {
			errs = append(errs, fmt.Errorf("session %d: no entry %s in the curated lists", i+1, s.Entry))
			continue
		}
		if s.Endpoint == "" {
			continue
		}
		found := false
		for _, e := range check.TargetsOf(list, r, all).Endpoints {
			found = found || e.Label == s.Endpoint
		}
		if !found {
			errs = append(errs, fmt.Errorf("session %d: %s has no endpoint %q", i+1, s.Entry, s.Endpoint))
		}
	}
	run := strings.TrimSuffix(path, record.TunnelSuffix) + ".jsonl"
	if rb, err := os.ReadFile(run); err == nil {
		if r, err := record.Parse(bytes.NewReader(rb)); err == nil && (r.Header.Vantage != v || r.Header.Date != t.Date) {
			errs = append(errs, fmt.Errorf("the vantage differs from that of %s", filepath.Base(run)))
		}
	}
	return errors.Join(errs...)
}

// projectVantage: a measurement under a project vantage point's label is that vantage point, and names neither its
// AS nor its operator, which would name the hoster (docs/RELEASES.md «Outside contributions»). Other labels, in the
// registry or not, are not refused: a measurement that does not match its registry line only does not count.
func projectVantage(repo *lists.Repo, v record.Vantage) []error {
	p, ok := repo.Vantages[v.Label]
	if !ok || p.Contributor != lists.Project {
		return nil
	}
	var errs []error
	if v.ASN != 0 || v.Operator != "" {
		errs = append(errs, fmt.Errorf("%s is a project vantage point's label: no asn and no operator", v.Label))
	}
	if v.Country != p.Country || v.Kind != p.Kind {
		errs = append(errs, fmt.Errorf("%s is a project vantage point's label: country %s and kind %s", v.Label, p.Country, p.Kind))
	}
	return errs
}

// known checks that a result names an entry of the lists, or an explicit address.
func known(repo *lists.Repo, list, id, endpoint string) error {
	all := map[string]bool{"udp": true, "tcp": true, "dot": true, "doh": true}
	var t check.Target
	switch {
	case list == "addr":
		if !strings.HasPrefix(id, "addr-") {
			return fmt.Errorf("explicit address with id %q", id)
		}
		for _, a := range lists.FindAddrs(endpoint) {
			if ip, err := netip.ParseAddr(a); err != nil || lists.IsPrivate(ip) {
				return fmt.Errorf("explicit endpoint %q: a private address is written as private", endpoint)
			}
		}
		return nil
	case strings.HasSuffix(list, "-draft"):
		cc := strings.TrimSuffix(list, "-draft")
		d, ok := repo.FindDraft(cc, id)
		if !ok {
			return fmt.Errorf("no draft %s/%s", list, id)
		}
		t = check.DraftTarget(cc, d, all)
	default:
		r, ok := repo.Find(list, id)
		if !ok {
			return fmt.Errorf("no entry %s/%s in the lists", list, id)
		}
		t = check.TargetsOf(list, r, all)
	}
	for _, e := range t.Endpoints {
		if e.Label == endpoint {
			return nil
		}
	}
	return fmt.Errorf("%s/%s has no endpoint %q", list, id, endpoint)
}

// Private checks a run's bytes for what never belongs in one: an address anywhere but in an endpoint or an exit
// field, a client subnet, a private address outside an explicit endpoint's "private".
func Private(b []byte) error {
	var errs []error
	for n, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil {
			continue // Parse reports it
		}
		for k, v := range obj {
			for _, a := range addrsIn(v) {
				ok := (k == "endpoint" || k == "exit") && obj["type"] != "run" && obj["type"] != "control"
				if ip, err := netip.ParseAddr(a); err == nil && lists.IsPrivate(ip) && k == "exit" {
					ok = false
				}
				if !ok {
					errs = append(errs, fmt.Errorf("line %d: an address in %q: no address of the submitter goes in a run", n+1, k))
				}
			}
			if s, isStr := v.(string); isStr && strings.Contains(s, "client-subnet") {
				errs = append(errs, fmt.Errorf("line %d: a client subnet in %q", n+1, k))
			}
		}
	}
	return errors.Join(errs...)
}

func addrsIn(v any) []string {
	switch x := v.(type) {
	case string:
		return lists.FindAddrs(x)
	case map[string]any:
		var out []string
		for _, y := range x {
			out = append(out, addrsIn(y)...)
		}
		return out
	case []any:
		var out []string
		for _, y := range x {
			out = append(out, addrsIn(y)...)
		}
		return out
	}
	return nil
}
