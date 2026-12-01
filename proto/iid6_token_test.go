// Copyright (c) 2026 Christian Kamien. MIT License, see LICENSE.

package proto

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// testIIDToken is the address a user asks for with "ip token set ::53": the
// low 64 bits are 0000:0000:0000:0053, which no byte-order slip leaves intact
// (dhcp-golib#103).
var testIIDToken = [8]byte{0, 0, 0, 0, 0, 0, 0, 0x53}

func testParams6Token() Params6 {
	p := testParams6SLAAC()
	p.IID = IIDModeToken
	p.IIDToken = testIIDToken
	p.LinkAddr = nil
	return p
}

func TestTheTokenModeIsDeclaredAndPrintsByName(t *testing.T) {
	if !slices.Contains(AllIIDModes(), IIDModeToken) {
		t.Fatalf("AllIIDModes is %v", AllIIDModes())
	}
	for _, m := range AllIIDModes() {
		if strings.HasPrefix(m.String(), "iidmode(") {
			t.Errorf("declared mode %d prints as %q", uint8(m), m)
		}
	}
	if got := IIDModeToken.String(); got != "token" {
		t.Errorf("the token mode prints as %q", got)
	}
}

// RFC 5453 section 3 Table 1 and the registry it creates (dhcp-golib#103).
func TestValidateIIDTokenRefusesTheReservedIdentifiers(t *testing.T) {
	cases := []struct {
		name string
		tok  [8]byte
		want error
	}{
		{"all zeros", [8]byte{}, ErrZeroIIDToken},
		{"first reserved subnet anycast", [8]byte{0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x80}, ErrReservedIIDToken},
		{"inside the subnet anycast range", [8]byte{0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc3}, ErrReservedIIDToken},
		{"last reserved subnet anycast", [8]byte{0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, ErrReservedIIDToken},
		{"first of the IANA Ethernet block", [8]byte{0x02, 0x00, 0x5e, 0xff, 0xfe, 0, 0, 0}, ErrReservedIIDToken},
		{"the Proxy Mobile IPv6 identifier", [8]byte{0x02, 0x00, 0x5e, 0xff, 0xfe, 0, 0x52, 0x13}, ErrReservedIIDToken},
		{"last of the IANA Ethernet block", [8]byte{0x02, 0x00, 0x5e, 0xff, 0xfe, 0xff, 0xff, 0xff}, ErrReservedIIDToken},
		{"just under the subnet anycast range", [8]byte{0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, nil},
		{"one octet off the subnet anycast prefix", [8]byte{0xfd, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff}, nil},
		{"first octet off the subnet anycast prefix", [8]byte{0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, nil},
		{"just past the IANA Ethernet block", [8]byte{0x02, 0x00, 0x5e, 0xff, 0xff, 0, 0, 0}, nil},
		{"the same OUI without the FF FE filler", [8]byte{0x02, 0x00, 0x5e, 0x00, 0x00, 0, 0, 1}, nil},
		{"the one a user asks for", testIIDToken, nil},
		{"a lone low bit", [8]byte{0, 0, 0, 0, 0, 0, 0, 1}, nil},
		{"a lone high bit", [8]byte{0x80}, nil},
	}
	for _, c := range cases {
		err := ValidateIIDToken(c.tok)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s (%x): got %v, want %v", c.name, c.tok, err, c.want)
		}
	}
}

func TestNewSixRefusesATokenParamsItCannotRun(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Params6)
		want error
		text string
	}{
		{"no token", func(p *Params6) { p.IIDToken = [8]byte{} }, ErrZeroIIDToken, "RFC 5453"},
		{"a reserved subnet anycast token", func(p *Params6) { p.IIDToken = [8]byte{0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x90} }, ErrReservedIIDToken, "reserved"},
		{"a reserved Ethernet block token", func(p *Params6) { p.IIDToken = [8]byte{0x02, 0x00, 0x5e, 0xff, 0xfe, 0x12, 0x34, 0x56} }, ErrReservedIIDToken, "reserved"},
	}
	for _, mode := range []Mode6{Mode6SLAAC, Mode6Auto} {
		for _, c := range cases {
			p := testParams6Token()
			p.Mode = mode
			c.edit(&p)
			_, err := New6(p)
			if !errors.Is(err, c.want) {
				t.Errorf("%s, %s: New6 answered %v, want %v", mode, c.name, err, c.want)
			} else if !strings.Contains(err.Error(), c.text) {
				t.Errorf("%s, %s: the error %q does not name its reason", mode, c.name, err)
			}
		}
	}
}

// A token that no mode reads would be dropped without a word (dhcp-golib#103).
func TestNewSixRefusesATokenSetUnderAnotherIdentifierMode(t *testing.T) {
	for _, mode := range []Mode6{Mode6DHCP, Mode6SLAAC, Mode6Auto} {
		for name, p := range map[string]Params6{"eui64": testParams6SLAAC(), "stable-privacy": testParams6Stable()} {
			p.Mode = mode
			p.IIDToken = testIIDToken
			if _, err := New6(p); !errors.Is(err, ErrIIDTokenWithoutTokenMode) {
				t.Errorf("%s under %s: New6 answered %v, want %v", name, mode, err, ErrIIDTokenWithoutTokenMode)
			}
		}
	}
}

// The token mode reads no link address, so it asks for none; the mode that
// forms nothing checks nothing, as stable-privacy does (dhcp-golib#103).
func TestNewSixAcceptsATokenParamsWithoutALinkAddress(t *testing.T) {
	ok := map[string]func(*Params6){
		"no link address":                    func(p *Params6) { p.LinkAddr = nil },
		"a link address of an unusable size": func(p *Params6) { p.LinkAddr = []byte{1, 2, 3} },
		"no secret and no Net_Iface":         func(p *Params6) { p.IIDSecret, p.IIDNetIface = nil, nil },
		"Auto mode":                          func(p *Params6) { p.Mode = Mode6Auto },
		"a zero token where no SLAAC":        func(p *Params6) { p.IIDToken = [8]byte{}; p.Mode = Mode6DHCP },
	}
	for name, edit := range ok {
		p := testParams6Token()
		edit(&p)
		if _, err := New6(p); err != nil {
			t.Errorf("%s: New6 refused it: %v", name, err)
		}
	}
}

// The identifier modes that existed before keep their rules (dhcp-golib#103).
func TestTheTokenFieldChangesNothingForTheOtherModes(t *testing.T) {
	if _, err := New6(testParams6SLAAC()); err != nil {
		t.Errorf("EUI-64 with no token: %v", err)
	}
	if _, err := New6(testParams6Stable()); err != nil {
		t.Errorf("stable-privacy with no token: %v", err)
	}
	p := testParams6SLAAC()
	p.LinkAddr = nil
	if _, err := New6(p); !errors.Is(err, ErrNoLinkAddr) {
		t.Errorf("EUI-64 with no link address: %v, want %v", err, ErrNoLinkAddr)
	}
	p = testParams6Stable()
	p.IIDSecret = p.IIDSecret[:15]
	if _, err := New6(p); !errors.Is(err, ErrShortIIDSecret) {
		t.Errorf("stable-privacy with a short secret: %v, want %v", err, ErrShortIIDSecret)
	}
}

// A retry of a one-identifier source re-forms the refused address and is
// skipped by the refused table, so only the budget itself shows it
// (dhcp-golib#103).
func TestATokenSourceHasNoRetryBudget(t *testing.T) {
	if n := testParams6Token().iidSource().retries(); n != 0 {
		t.Errorf("the token source allows %d re-formed addresses", n)
	}
	if n := testParams6Stable().iidSource().retries(); n != IDGenRetries {
		t.Errorf("the stable-privacy source allows %d re-formed addresses, want %d", n, IDGenRetries)
	}
}
