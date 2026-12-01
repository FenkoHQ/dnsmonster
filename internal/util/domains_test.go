package util

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const domainListName = "domains.csv"

// writeDomainList writes the lines to a CSV file in a per-test directory.
func writeDomainList(t *testing.T, lines ...string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), domainListName)
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing domain list: %v", err)
	}

	return path
}

// keepDomainFilters restores the skip and allow lists once the test ends, so
// a loaded list cannot leak into other tests.
func keepDomainFilters(t *testing.T) {
	t.Helper()

	domainFilterMu.Lock()
	saved := GeneralFlags
	domainFilterMu.Unlock()

	t.Cleanup(func() {
		domainFilterMu.Lock()
		GeneralFlags = saved
		domainFilterMu.Unlock()
	})
}

// Suffix matching depends on reverse, including for names that are not ASCII.
func TestReverse(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"single", "a", "a"},
		{"even length", "ab", "ba"},
		{"odd length", "abc", "cba"},
		{"fqdn", "example.com.", ".moc.elpmaxe"},
		{"multibyte", "münchen.de", "ed.nehcnüm"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := reverse(tt.in); got != tt.want {
				t.Errorf("reverse(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// Each entry type must land in its own structure: prefixes and suffixes in
// their trees (suffixes reversed), everything in the type table, lowercased.
func TestLoadDomainsCsv(t *testing.T) {
	path := writeDomainList(t,
		"Ads.,prefix",
		"track.,PREFIX",
		".Example.com.,suffix",
		"Exact.Example.net.,fqdn",
	)

	prefixTst, suffixTst, typeHt, err := LoadDomainsCsv(path)
	if err != nil {
		t.Fatalf("LoadDomainsCsv(): %v", err)
	}

	wantHt := map[string]uint8{
		"ads.":               matchPrefix,
		"track.":             matchPrefix,
		".moc.elpmaxe.":      matchSuffix,
		"exact.example.net.": matchFQDN,
	}
	if !reflect.DeepEqual(typeHt, wantHt) {
		t.Errorf("type table = %v, want %v", typeHt, wantHt)
	}

	if prefixTst.Len() != 2 || !prefixTst.Has("ads.") || !prefixTst.Has("track.") {
		t.Errorf("prefix tree has %d entries, want ads. and track.", prefixTst.Len())
	}
	if suffixTst.Len() != 1 || !suffixTst.Has(".moc.elpmaxe.") {
		t.Errorf("suffix tree has %d entries, want the reversed suffix", suffixTst.Len())
	}
	if suffixTst.Has(".example.com.") {
		t.Error("suffix tree holds the suffix unreversed")
	}
}

// Lines that are not "domain,type" are kept as exact matches rather than
// dropped, so a plain list of domains still filters.
func TestLoadDomainsCsvMalformed(t *testing.T) {
	path := writeDomainList(t,
		"bare.example.com.",
		"typo.example.com.,sufix",
		"a.example.com.,fqdn,extra",
	)

	prefixTst, suffixTst, typeHt, err := LoadDomainsCsv(path)
	if err != nil {
		t.Fatalf("LoadDomainsCsv(): %v", err)
	}

	wantHt := map[string]uint8{
		"bare.example.com.":         matchFQDN,
		"typo.example.com.":         matchFQDN,
		"a.example.com.,fqdn,extra": matchFQDN,
	}
	if !reflect.DeepEqual(typeHt, wantHt) {
		t.Errorf("type table = %v, want %v", typeHt, wantHt)
	}
	if prefixTst.Len() != 0 || suffixTst.Len() != 0 {
		t.Errorf("trees hold %d prefix and %d suffix entries, want none", prefixTst.Len(), suffixTst.Len())
	}
}

// An empty list is valid and yields empty, usable structures.
func TestLoadDomainsCsvEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), domainListName)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("writing domain list: %v", err)
	}

	prefixTst, suffixTst, typeHt, err := LoadDomainsCsv(path)
	if err != nil {
		t.Fatalf("LoadDomainsCsv(): %v", err)
	}
	if prefixTst.Len() != 0 || suffixTst.Len() != 0 || len(typeHt) != 0 {
		t.Errorf("got %d prefix, %d suffix, %d typed entries, want none", prefixTst.Len(), suffixTst.Len(), len(typeHt))
	}
}

// A missing file must be an error with nothing returned, so the caller
// keeps its previous list.
func TestLoadDomainsCsvMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.csv")

	prefixTst, suffixTst, typeHt, err := LoadDomainsCsv(path)
	if err == nil {
		t.Fatal("LoadDomainsCsv() returned no error for a missing file")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("error %q does not name the file", err)
	}
	if prefixTst != nil || suffixTst != nil || typeHt != nil {
		t.Error("LoadDomainsCsv() returned data alongside an error")
	}
}

// A loaded skip list must drive CheckIfWeSkip for all three entry types,
// case-insensitively, and leave unrelated names alone.
func TestLoadSkipDomain(t *testing.T) {
	keepDomainFilters(t)

	GeneralFlags.SkipDomainsFile = writeDomainList(t,
		"ads.,prefix",
		".example.com.,suffix",
		"exact.example.net.,fqdn",
	)
	GeneralFlags.LoadSkipDomain()

	tests := []struct {
		fqdn     string
		wantSkip bool
	}{
		{"ads.vendor.io.", true},
		{"ADS.vendor.io.", true},
		{"www.example.com.", true},
		{"a.b.Example.com.", true},
		{"exact.example.net.", true},
		{"other.example.net.", false},
		{"vendor.ads.io.", false},
		{"example.org.", false},
	}

	for _, tt := range tests {
		t.Run(tt.fqdn, func(t *testing.T) {
			if got := CheckIfWeSkip(outputSkip, tt.fqdn); got != tt.wantSkip {
				t.Errorf("CheckIfWeSkip(skip, %q) = %v, want %v", tt.fqdn, got, tt.wantSkip)
			}
		})
	}
}

// A loaded allow list inverts the decision: listed names pass, the rest
// are skipped.
func TestLoadAllowDomain(t *testing.T) {
	keepDomainFilters(t)

	GeneralFlags.AllowDomainsFile = writeDomainList(t,
		"corp.,prefix",
		".example.com.,suffix",
		"exact.example.net.,fqdn",
	)
	GeneralFlags.LoadAllowDomain()

	tests := []struct {
		fqdn     string
		wantSkip bool
	}{
		{"corp.internal.", false},
		{"www.example.com.", false},
		{"EXACT.example.net.", false},
		{"other.example.net.", true},
		{"example.org.", true},
	}

	for _, tt := range tests {
		t.Run(tt.fqdn, func(t *testing.T) {
			if got := CheckIfWeSkip(outputAllow, tt.fqdn); got != tt.wantSkip {
				t.Errorf("CheckIfWeSkip(allow, %q) = %v, want %v", tt.fqdn, got, tt.wantSkip)
			}
		})
	}
}

// Output type 4 applies both lists: a name passes only when it is allowed
// and not skipped.
func TestCheckIfWeSkipBoth(t *testing.T) {
	keepDomainFilters(t)

	GeneralFlags.AllowDomainsFile = writeDomainList(t, ".example.com.,suffix")
	GeneralFlags.SkipDomainsFile = writeDomainList(t, "noisy.example.com.,fqdn")
	GeneralFlags.LoadAllowDomain()
	GeneralFlags.LoadSkipDomain()

	tests := []struct {
		fqdn     string
		wantSkip bool
	}{
		{"www.example.com.", false},
		{"noisy.example.com.", true},
		{"example.org.", true},
	}

	for _, tt := range tests {
		t.Run(tt.fqdn, func(t *testing.T) {
			if got := CheckIfWeSkip(outputBoth, tt.fqdn); got != tt.wantSkip {
				t.Errorf("CheckIfWeSkip(both, %q) = %v, want %v", tt.fqdn, got, tt.wantSkip)
			}
		})
	}
}

// A reload that fails must keep the list already in memory. Dropping it
// would silently stop filtering when a file is briefly unavailable.
func TestLoadSkipDomainKeepsOld(t *testing.T) {
	keepDomainFilters(t)

	const listed = "exact.example.net."

	GeneralFlags.SkipDomainsFile = writeDomainList(t, listed+",fqdn")
	GeneralFlags.LoadSkipDomain()

	GeneralFlags.SkipDomainsFile = filepath.Join(t.TempDir(), "absent.csv")
	GeneralFlags.LoadSkipDomain()

	if !CheckIfWeSkip(outputSkip, listed) {
		t.Error("skip list was dropped after a failed reload")
	}
}

// A prefix or suffix entry must match only names that really start or end
// with it. A name that diverges at the entry's last character is unrelated.
func TestSkipDivergesAtLastChar(t *testing.T) {
	keepDomainFilters(t)

	GeneralFlags.SkipDomainsFile = writeDomainList(t,
		"ads,prefix",
		".example.com.,suffix",
	)
	GeneralFlags.LoadSkipDomain()

	for _, fqdn := range []string{"adt.vendor.io.", "badexample.com."} {
		if CheckIfWeSkip(outputSkip, fqdn) {
			t.Errorf("CheckIfWeSkip(skip, %q) = true, want false", fqdn)
		}
	}
}

// A shorter entry must still match when a longer one diverges from the name
// at its last character.
func TestSkipShorterEntryMatches(t *testing.T) {
	keepDomainFilters(t)

	GeneralFlags.SkipDomainsFile = writeDomainList(t,
		"ad,prefix",
		"ads,prefix",
		".com.,suffix",
		"e.com.,suffix",
	)
	GeneralFlags.LoadSkipDomain()

	for _, fqdn := range []string{"adt.vendor.io.", "www.vendor.com."} {
		if !CheckIfWeSkip(outputSkip, fqdn) {
			t.Errorf("CheckIfWeSkip(skip, %q) = false, want true", fqdn)
		}
	}
}
