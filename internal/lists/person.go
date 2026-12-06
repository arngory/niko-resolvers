package lists

import (
	_ "embed"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// rules.yaml is shared with scripts/classify.py: one list of what looks like a natural person's name and of what
// marks a subscriber pool, so the script and the validator cannot drift apart.
//
//go:embed rules.yaml
var rulesYAML []byte

var rules struct {
	FirstNames         []string `yaml:"first_names"`
	PatronymicSuffixes []string `yaml:"patronymic_suffixes"`
	PossessivePattern  string   `yaml:"possessive_pattern"`
	EntrepreneurPat    string   `yaml:"entrepreneur_pattern"`
	SurnameSuffixes    []string `yaml:"surname_suffixes"`
	SurnameStoplist    []string `yaml:"surname_stoplist"`
	SubscriberTokens   []string `yaml:"subscriber_tokens"`
	SubscriberPrefixes []string `yaml:"subscriber_prefixes"`
	SubscriberPhrases  []string `yaml:"subscriber_phrases"`
	LegalForms         []string `yaml:"legal_forms"`
	BusinessMarkers    []string `yaml:"business_markers"`
}

var (
	possessiveRe   *regexp.Regexp
	entrepreneurRe *regexp.Regexp
)

func init() {
	if err := yaml.Unmarshal(rulesYAML, &rules); err != nil {
		panic("rules.yaml: " + err.Error())
	}
	possessiveRe = regexp.MustCompile(rules.PossessivePattern)
	entrepreneurRe = regexp.MustCompile(rules.EntrepreneurPat)
}

// The placeholders that stand for a registry text or a PTR that names a person: the only such values a draft may
// carry.
const (
	privatePerson    = "registry: assigned to a private person"
	entrepreneurText = "registry: assigned to an individual entrepreneur"
	redactedPTR      = "ptr: names a person (redacted)"
)

func letterTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) })
}

// LooksLikePerson reports whether text, read as the value of field, names a natural person: a first name, a Russian
// patronymic or a possessive surname in any field; an individual entrepreneur's marker in a netname, descr, AS name
// or note; a surname-like host label in a ptr. The placeholders are not names.
func LooksLikePerson(field, text string) bool {
	if text == privatePerson || text == entrepreneurText || text == redactedPTR {
		return false
	}
	toks := letterTokens(text)
	company := slices.ContainsFunc(toks, func(t string) bool { return slices.Contains(rules.LegalForms, t) })
	for _, t := range toks {
		if slices.Contains(rules.FirstNames, t) && !company {
			return true
		}
		for _, suf := range rules.PatronymicSuffixes {
			if strings.HasSuffix(t, suf) && len([]rune(t)) > len([]rune(suf)) {
				return true
			}
		}
	}
	if possessiveRe.MatchString(text) {
		return true
	}
	switch field {
	case "ptr":
		labels := strings.Split(strings.ToLower(text), ".")
		if len(labels) > 2 {
			labels = labels[:len(labels)-2]
		}
		for _, l := range labels {
			for _, part := range strings.FieldsFunc(l, func(r rune) bool { return r == '-' || r == '_' }) {
				w := strings.Map(func(r rune) rune {
					if unicode.IsLetter(r) {
						return r
					}
					return -1
				}, part)
				if len(w) < 6 || slices.Contains(rules.SurnameStoplist, w) {
					continue
				}
				for _, suf := range rules.SurnameSuffixes {
					if strings.HasSuffix(w, suf) {
						return true
					}
				}
			}
		}
	case "netname", "descr", "org", "name", "as_org", "notes":
		if entrepreneurRe.MatchString(text) {
			return true
		}
	}
	return false
}

// SubscriberIndicator reports whether text carries a mark of a subscriber pool: pppoe, dsl, dhcp, dynamic,
// broadband, ftth, fttb, "abon...", "home users", "private person".
func SubscriberIndicator(text string) bool {
	low := strings.ToLower(text)
	for _, p := range rules.SubscriberPhrases {
		if strings.Contains(low, p) {
			return true
		}
	}
	for _, t := range letterTokens(text) {
		if slices.Contains(rules.SubscriberTokens, t) {
			return true
		}
		for _, pre := range rules.SubscriberPrefixes {
			if strings.HasPrefix(t, pre) {
				return true
			}
		}
	}
	return false
}
