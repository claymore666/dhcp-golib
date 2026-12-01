// Copyright (c) 2026 Christian Kamien. MIT License, see LICENSE.

package lease

import (
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"github.com/claymore666/dhcp-golib/proto"
)

var snapshotIIDToken = [8]byte{0, 0, 0, 0, 0, 0, 0, 0x53}

func tokenParams6() proto.Params6 {
	p := testParams6()
	p.Mode = proto.Mode6SLAAC
	p.IID = proto.IIDModeToken
	p.IIDToken = snapshotIIDToken
	return p
}

// The token is persisted with the record: a replay re-forms the run's
// addresses only from it (dhcp-golib#103).
func TestASnapshotKeepsTheTokenThroughTheRecordsEncoding(t *testing.T) {
	p := tokenParams6()
	snap := SnapshotParams6(p)
	p.IIDToken[7] ^= 0xff
	if snap.IIDToken != snapshotIIDToken {
		t.Errorf("the snapshot's token is %x after the caller's write, want %x", snap.IIDToken, snapshotIIDToken)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var back proto.Params6
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.IIDToken != snapshotIIDToken || back.IID != proto.IIDModeToken {
		t.Errorf("the token did not survive the record's encoding: mode %s, token %x", back.IID, back.IIDToken)
	}
}

// A token run's journal replays from its record, encoded as the store
// encodes it, to the prefix-and-token address; another token diverges, and
// a record that lost the token is refused rather than replayed as EUI-64
// (dhcp-golib#103).
func TestATokenRunReplaysFromItsEncodedRecordToTheTokenAddress(t *testing.T) {
	want := func() string {
		b := netip.MustParseAddr(slaacRAPrefix).As16()
		copy(b[8:], snapshotIIDToken[:])
		return netip.AddrFrom16(b).String()
	}()

	r := newRig6(t, tokenParams6(), silent6)
	r.nd.injectFrom(raWithAutonomousPrefix(86400, 14400), raRouter)
	r.settleDAD(t, want, false)
	e := r.takeEvent(t)
	if e.Kind != Acquired || len(e.Lease.Addrs) != 1 || e.Lease.Addrs[0].Addr.Addr().String() != want {
		t.Fatalf("the run reported %s with %v, want acquired with %s", e.Kind, e.Lease.Addrs, want)
	}
	_ = r.stop()

	entries := r.mgr.Journal6()
	saved, ok := r.mgr.Params6()
	if !ok {
		t.Fatal("a v6 manager reports no v6 parameters")
	}
	if saved.IIDToken != snapshotIIDToken {
		t.Fatalf("the manager reports the token %x, want %x", saved.IIDToken, snapshotIIDToken)
	}
	raw, err := json.Marshal(v6ParamsRecord(t, saved))
	if err != nil {
		t.Fatal(err)
	}
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Params6 == nil {
		t.Fatal("the decoded record kept no v6 parameters")
	}

	var upto []proto.JournalEntry6
	for _, e := range entries {
		upto = append(upto, e)
		if !e.Note && e.To == proto.State6Bound {
			break
		}
	}
	if len(upto) == len(entries) {
		t.Fatal("the journal never reached BOUND6")
	}
	res, err := proto.Replay6(*rec.Params6, upto)
	if err != nil {
		t.Fatalf("the run's journal does not replay from its decoded record: %v", err)
	}
	if !res.Held || len(res.Lease.Addrs) != 1 || res.Lease.Addrs[0].Addr.String() != want {
		t.Errorf("the replay holds %v, want %s", res.Lease.Addrs, want)
	}

	other := *rec.Params6
	other.IIDToken = [8]byte{0, 0, 0, 0, 0, 0, 0, 0x54}
	if _, err := proto.Replay6(other, upto); !errors.Is(err, proto.ErrReplayDiverged) {
		t.Errorf("replaying with another token gave %v, want a divergence", err)
	}
	lost := *rec.Params6
	lost.IIDToken = [8]byte{}
	if _, err := proto.Replay6(lost, upto); !errors.Is(err, proto.ErrZeroIIDToken) {
		t.Errorf("a record that lost its token gave %v, want %v", err, proto.ErrZeroIIDToken)
	}
}
