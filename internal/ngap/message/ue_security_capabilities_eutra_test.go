package message

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/nas/ie"
)

// TS 38.413 9.3.1.86: the E-UTRA encryption/integrity bitmaps in
// UESecurityCapabilities carry the algorithms the UE supports, mirrored from
// its NAS UE security capability. The builder hardcoded both to zero.
func TestBuildUESecurityCapabilitiesEncodesEUTRABitmaps(t *testing.T) {
	amfUe := &context.AmfUe{
		UESecurityCapability: ie.UESecCapability{
			Length:     4,
			EA1_128_5G: true,
			EA2_128_5G: true,
			EA3_128_5G: true,
			IA1_128_5G: true,
			IA2_128_5G: true,
			IA3_128_5G: true,
			EEA1_128:   true,
			EEA2_128:   true,
			EEA3_128:   true,
			EIA1_128:   true,
			EIA2_128:   true,
			EIA3_128:   true,
		},
	}

	got := buildUESecurityCapabilities(amfUe)
	require.NotNil(t, got)
	// Keep asserting the existing NR encoding so the E-UTRA mapping is added
	// without changing NR behavior.
	require.Equal(t, []byte{0xe0, 0x00}, got.NRencryptionAlgorithms.Value.Bytes)
	require.Equal(t, []byte{0xe0, 0x00}, got.NRintegrityProtectionAlgorithms.Value.Bytes)
	require.Equal(t, uint64(16), got.EUTRAencryptionAlgorithms.Value.BitLength)
	require.Equal(t, uint64(16), got.EUTRAintegrityProtectionAlgorithms.Value.BitLength)
	require.Equal(t, []byte{0xe0, 0x00}, got.EUTRAencryptionAlgorithms.Value.Bytes)
	require.Equal(t, []byte{0xe0, 0x00}, got.EUTRAintegrityProtectionAlgorithms.Value.Bytes)

	empty := buildUESecurityCapabilities(&context.AmfUe{})
	require.Equal(t, []byte{0x00, 0x00}, empty.EUTRAencryptionAlgorithms.Value.Bytes)
	require.Equal(t, []byte{0x00, 0x00}, empty.EUTRAintegrityProtectionAlgorithms.Value.Bytes)
}
