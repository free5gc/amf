package context

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A re-authentication of a UE with a valid security context must still lead to a security mode command.
func TestDerivateKamfNeedsSecurityModeControl(t *testing.T) {
	ue := &AmfUe{
		Supi:                     "imsi-208930000000001",
		ABBA:                     []uint8{0x00, 0x00},
		Kseaf:                    "6b2a8b3d0e7c1f4a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2",
		SecurityContextAvailable: true,
	}
	ue.NgKsi.Ksi = 1
	require.True(t, ue.SecurityContextIsValid())

	require.NoError(t, ue.DerivateKamf())

	require.NotEmpty(t, ue.Kamf)
	require.False(t, ue.SecurityContextIsValid(), "the new KAMF was taken for the valid security context")
}

// A derivation that fails must say so, and must leave the previous KAMF where it was instead of
// half-updating the security context (issue #1745).
func TestDerivateKamfReportsFailure(t *testing.T) {
	const goodKseaf = "6b2a8b3d0e7c1f4a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2"
	const staleKamf = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

	tests := []struct {
		name  string
		supi  string
		kseaf string
	}{
		{name: "supi without the imsi-/supi- prefix", supi: "208930000000001", kseaf: goodKseaf},
		{name: "supi too short", supi: "imsi-1234", kseaf: goodKseaf},
		{name: "empty supi", supi: "", kseaf: goodKseaf},
		{name: "kseaf that is not hex", supi: "imsi-208930000000001", kseaf: "not-hex"},
		{name: "kseaf with an odd number of hex digits", supi: "imsi-208930000000001", kseaf: "abc"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ue := &AmfUe{
				Supi:                     tt.supi,
				ABBA:                     []uint8{0x00, 0x00},
				Kseaf:                    tt.kseaf,
				Kamf:                     staleKamf,
				SecurityContextAvailable: true,
			}
			ue.NgKsi.Ksi = 1

			err := ue.DerivateKamf()

			require.Error(t, err)
			require.Equal(t, staleKamf, ue.Kamf, "a failed derivation must not touch the stored KAMF")
			require.True(t, ue.SecurityContextIsValid(),
				"a failed derivation must not take the existing security context away")
		})
	}
}

// The derivation has to keep working for a supi- identity too, which the regexp accepts.
func TestDerivateKamfAcceptsSupiIdentity(t *testing.T) {
	ue := &AmfUe{
		Supi:  "supi-208930000000001",
		ABBA:  []uint8{0x00, 0x00},
		Kseaf: "6b2a8b3d0e7c1f4a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2",
	}

	require.NoError(t, ue.DerivateKamf())
	require.NotEmpty(t, ue.Kamf)
}

// The same Kseaf and the same SUPI must give the same KAMF twice, and a different Kseaf a different one.
func TestDerivateKamfIsDeterministic(t *testing.T) {
	newUe := func(kseaf string) *AmfUe {
		return &AmfUe{
			Supi:  "imsi-208930000000001",
			ABBA:  []uint8{0x00, 0x00},
			Kseaf: kseaf,
		}
	}

	first := newUe("6b2a8b3d0e7c1f4a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2")
	second := newUe("6b2a8b3d0e7c1f4a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2")
	other := newUe("ff2a8b3d0e7c1f4a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2")

	require.NoError(t, first.DerivateKamf())
	require.NoError(t, second.DerivateKamf())
	require.NoError(t, other.DerivateKamf())

	require.Equal(t, first.Kamf, second.Kamf)
	require.NotEqual(t, first.Kamf, other.Kamf)
}
