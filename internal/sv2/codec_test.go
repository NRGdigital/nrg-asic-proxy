package sv2

import (
	"bytes"
	"testing"
)

func TestCodecRoundTripsAndTamperReject(t *testing.T) {
	ntime := uint32(1700000123)
	msgs := []Message{
		&SetupConnection{Protocol: 0, MinVersion: 2, MaxVersion: 2, Flags: 1, EndpointHost: "pool.example", EndpointPort: 34254, Vendor: "NRG", HardwareVersion: "hw", Firmware: "v1", DeviceID: "d1"},
		&SetupConnectionSuccess{UsedVersion: 2, Flags: 0},
		&SetupConnectionError{Flags: 1, ErrorCode: "unsupported-version"},
		&ChannelEndpointChanged{ChannelID: 1},
		&Reconnect{NewHost: "new.example", NewPort: 34255},
		&OpenStandardMiningChannel{RequestID: 1, UserIdentity: "u1", NominalHashRate: 1e12, MaxTarget: [32]byte{0xff}},
		&OpenStandardMiningChannelSuccess{RequestID: 1, ChannelID: 2, Target: [32]byte{1}, ExtranoncePrefix: []byte{1, 2}, GroupChannelID: 3},
		&OpenMiningChannelError{RequestID: 1, ErrorCode: "bad-user"},
		&OpenExtendedMiningChannel{RequestID: 2, UserIdentity: "u2", NominalHashRate: 2e12, MaxTarget: [32]byte{0xff}, MinExtranonceSize: 4},
		&OpenExtendedMiningChannelSuccess{RequestID: 2, ChannelID: 4, Target: [32]byte{2}, ExtranonceSize: 8, ExtranoncePrefix: []byte{3, 4}, GroupChannelID: 5},
		&NewMiningJob{ChannelID: 2, JobID: 10, MinNTime: &ntime, Version: 0x20000000, MerkleRoot: [32]byte{9}},
		&NewExtendedMiningJob{ChannelID: 4, JobID: 11, MinNTime: nil, Version: 0x20000000, VersionRollingAllowed: true, MerklePath: [][32]byte{{1}, {2}}, CoinbaseTxPrefix: []byte{0xaa}, CoinbaseTxSuffix: []byte{0xbb}},
		&UpdateChannel{ChannelID: 4, NominalHashRate: 5e12, MaxTarget: [32]byte{0xff}},
		&UpdateChannelError{ChannelID: 4, ErrorCode: "max-target-out-of-range"},
		&CloseChannel{ChannelID: 4, ReasonCode: "shutdown"},
		&SetExtranoncePrefix{ChannelID: 4, ExtranoncePrefix: []byte{9, 8, 7}},
		&SubmitSharesStandard{ChannelID: 2, SequenceNumber: 1, JobID: 10, Nonce: 42, NTime: ntime, Version: 0x20000000},
		&SubmitSharesExtended{ChannelID: 4, SequenceNumber: 2, JobID: 11, Nonce: 43, NTime: ntime, Version: 0x20002000, Extranonce: []byte{1, 2, 3, 4}},
		&SubmitSharesSuccess{ChannelID: 4, LastSequenceNumber: 2, NewSubmitsAcceptedCount: 1, NewSharesSum: 100},
		&SubmitSharesError{ChannelID: 4, SequenceNumber: 2, ErrorCode: "stale-share"},
		&SetNewPrevHash{ChannelID: 4, JobID: 11, PrevHash: [32]byte{5}, MinNTime: ntime, NBits: 0x1d00ffff},
		&SetTarget{ChannelID: 4, Target: [32]byte{0x7f}},
		&SetGroupChannel{GroupChannelID: 5, ChannelIDs: []uint32{2, 4}},
	}
	for _, m := range msgs {
		frame, err := MarshalFrame(m)
		if err != nil {
			t.Fatalf("MarshalFrame(%T): %v", m, err)
		}
		got, err := UnmarshalFrame(frame)
		if err != nil {
			t.Fatalf("UnmarshalFrame(%T): %v", m, err)
		}
		reencoded, err := MarshalFrame(got)
		if err != nil || !bytes.Equal(frame, reencoded) {
			t.Fatalf("round-trip mismatch for %T: err=%v", m, err)
		}
	}

	// Truncated & unknown extension checks.
	if _, err := UnmarshalFrame([]byte{0, 1}); err == nil {
		t.Fatal("expected error for short frame")
	}
	if _, err := UnmarshalFrame([]byte{0x01, 0x00, 0x00, 0, 0, 0}); err == nil {
		t.Fatal("expected error for unknown extension")
	}
}

func TestAuthorityParseRejectsInvalid(t *testing.T) {
	if _, err := parseEndpoint("http://pool:3333"); err == nil {
		t.Fatal("expected error for non-stratum2 scheme")
	}
	if _, err := parseEndpoint("stratum2+tcp://pool:34254"); err == nil {
		t.Fatal("expected error for missing authority key")
	}
	if _, err := parseEndpoint("stratum2+tcp://pool:34254/1111111111111111111111111111111111111111"); err == nil {
		t.Fatal("expected error for invalid Base58Check authority key")
	}
}
