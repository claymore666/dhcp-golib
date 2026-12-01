// Copyright (c) 2026 Christian Kamien. MIT License, see LICENSE.

package proto

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// tokenAddr is prefix's upper 64 bits and tok, joined here and not by the
// code under test (dhcp-golib#103).
func tokenAddr(prefix string, tok [8]byte) netip.Addr {
	b := netip.MustParsePrefix(prefix).Masked().Addr().As16()
	copy(b[8:], tok[:])
	return netip.AddrFrom16(b)
}

func tokenStart(t *testing.T, p Params6, prefixes ...[]byte) (*Machine6, []Action) {
	t.Helper()
	m := newMachine6(t, p)
	_, a1 := m.Step(at(0), 0, Simple(EvStart))
	_, a2 := m.Step(at(1), 0, raEvent6(t, ra6(false, false, prefixes...)))
	return m, append(a1, a2...)
}

// RFC 4862 section 5.5.3 d: the address is the prefix bits and the identifier,
// and a token is the identifier as supplied, so the u/g bit is not inverted
// and no octet moves (dhcp-golib#103).
func TestATokenAddressIsThePrefixAndTheTokenOverTwoPrefixes(t *testing.T) {
	for _, tok := range [][8]byte{
		testIIDToken,
		{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44},
		{0x02, 0x42, 0xac, 0x11, 0x00, 0x00, 0x00, 0x02},
	} {
		p := testParams6Token()
		p.IIDToken = tok
		_, acts := tokenStart(t, p,
			pio("2001:db8:1::", 64, true, 86400, 14400),
			pio("2001:db8:2::dead:beef", 64, true, 86400, 14400))
		got := dadTargets(acts)
		want := []netip.Addr{tokenAddr("2001:db8:1::/64", tok), tokenAddr("2001:db8:2::/64", tok)}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("token %x formed %v, want %v.%s", tok, got, want, journalLines(acts))
		}
		for _, a := range got {
			if b := a.As16(); [8]byte(b[8:]) != tok {
				t.Errorf("the low 64 bits of %s are %x, want the token %x", a, b[8:], tok)
			}
		}
	}
}

func TestATokenAddressIsTheSameWhateverTheLinkAddressIs(t *testing.T) {
	var seen []string
	for _, hw := range [][]byte{nil, testLinkAddr6, {0x00, 0x11, 0x22, 0x33, 0x44, 0x55}} {
		p := testParams6Token()
		p.LinkAddr = hw
		_, acts := tokenStart(t, p, pio(testSLAACPrefix, 64, true, 86400, 14400))
		seen = append(seen, fmt.Sprint(dadTargets(acts)))
	}
	want := fmt.Sprint([]netip.Addr{tokenAddr("2001:db8:1::/64", testIIDToken)})
	for i, s := range seen {
		if s != want {
			t.Errorf("link address %d formed %s, want %s", i, s, want)
		}
	}
}

// A clean check binds the lease on the token address (dhcp-golib#103).
func TestACleanTokenAddressIsTheOneTheCallerIsGiven(t *testing.T) {
	m, _ := tokenStart(t, testParams6Token(), pio(testSLAACPrefix, 64, true, 86400, 14400))
	a := tokenAddr("2001:db8:1::/64", testIIDToken)
	s, acts := m.Step(at(2), 0, DADResult(a, false))
	if s != State6Bound {
		t.Fatalf("a clean token address left the machine in %s.%s", s, journalLines(acts))
	}
	acq, ok := find(acts, ActLeaseAcquired)
	if !ok || len(acq.Lease6.Addrs) != 1 || acq.Lease6.Addrs[0].Addr != a {
		t.Fatalf("the announced lease is %+v, want the one address %s", acq.Lease6.Addrs, a)
	}
}

// RFC 4862 section 5.4 ends at "the address is not unique" and the token has
// no second identifier, so the prefix ends as EUI-64's does; RFC 7217 section
// 6's retry is not borrowed (dhcp-golib#103).
func TestADuplicateTokenAddressEndsThePrefixAndNothingElseIsFormed(t *testing.T) {
	m, all := tokenStart(t, testParams6Token(), pio(testSLAACPrefix, 64, true, 86400, 14400))
	a := tokenAddr("2001:db8:1::/64", testIIDToken)
	s, acts := m.Step(at(2), 0, DADResult(a, true))
	all = append(all, acts...)
	if got := dadTargets(acts); len(got) != 0 {
		t.Fatalf("after the duplicate duplicate address detection runs on %v", got)
	}
	if f, ok := find(acts, ActFailed); !ok || f.Reason != ReasonConflict {
		t.Fatalf("the duplicate ended with %+v, want a %s failure.%s", f, ReasonConflict, journalLines(acts))
	}
	if s != State6Discovering {
		t.Errorf("the machine is in %s, want %s", s, State6Discovering)
	}
	if got := m.SLAACCounters().Conflicts; got != 1 {
		t.Errorf("the conflict counter is %d, want 1", got)
	}
	if strings.Contains(journalLines(acts), "DAD_Counter") {
		t.Errorf("the journal names a retry.%s", journalLines(acts))
	}

	ignored := m.SLAACCounters().Ignored[SLAACIgnoreDuplicate]
	_, acts = m.Step(at(20), 0, raEvent6(t, ra6(false, false, pio(testSLAACPrefix, 64, true, 86400, 14400))))
	all = append(all, acts...)
	if got := dadTargets(acts); len(got) != 0 {
		t.Errorf("the next advertisement formed %v on the refused prefix", got)
	}
	if got := m.SLAACCounters().Ignored[SLAACIgnoreDuplicate]; got != ignored+1 {
		t.Errorf("the repeat was charged %d to SLAACIgnoreDuplicate, want 1", got-ignored)
	}
	for _, x := range dadTargets(all) {
		if x != a {
			t.Errorf("an address other than the token's was formed: %s", x)
		}
	}
	if _, held := m.Lease(); held {
		t.Error("the machine holds a lease on a refused prefix")
	}
}

// The Auto fallback forms through the same identifier choice, with no link
// address (dhcp-golib#103).
func TestTheAutoFallbackFormsTheTokenAddressWithoutALinkAddress(t *testing.T) {
	p := testParams6Token()
	p.Mode = Mode6Auto
	m := newMachine6(t, p)
	m.Step(at(0), 0, Simple(EvStart))
	_, acts := m.Step(at(1), 0, raEvent6(t, ra6(true, false, pio(testSLAACPrefix, 64, true, 86400, 14400))))
	d, ok := timerSet(acts, Timer6AutoFallback)
	if !ok {
		t.Fatalf("no fallback deadline was armed.%s", journalLines(acts))
	}
	_, acts = m.Step(at(1).Add(d), 0, TimerFired(Timer6AutoFallback))
	want := tokenAddr("2001:db8:1::/64", testIIDToken)
	if got := dadTargets(acts); len(got) != 1 || got[0] != want {
		t.Fatalf("the fallback runs duplicate address detection on %v, want [%s].%s", got, want, journalLines(acts))
	}
	if n := m.SLAACCounters().Ignored[SLAACIgnoreLinkAddr]; n != 0 {
		t.Errorf("%d prefix(es) were charged to the link address in token mode", n)
	}
}

// The journal names the formed address, which is the prefix and the token, and
// no mode by number (dhcp-golib#103).
func TestTheTokenModeJournalNamesTheAddressAndNoUndeclaredMode(t *testing.T) {
	m, all := tokenStart(t, testParams6Token(), pio(testSLAACPrefix, 64, true, 86400, 14400))
	_, acts := m.Step(at(2), 0, DADResult(tokenAddr("2001:db8:1::/64", testIIDToken), true))
	all = append(all, acts...)
	text := journalLines(all)
	if !strings.Contains(text, "2001:db8:1::53") {
		t.Errorf("the journal does not name the formed address.%s", text)
	}
	if strings.Contains(text, "iidmode(") {
		t.Errorf("the journal prints a mode by number.%s", text)
	}
	for _, form := range []string{fmt.Sprint(testIIDToken), "0000000000000053"} {
		if strings.Contains(text, form) {
			t.Errorf("the journal carries the token as %q.%s", form, text)
		}
	}
}
