package ngap

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

// A UE registers on a new N2 connection while the AMF still holds its old one. The AMF releases the old connection
// once the new UE context has a valid 5G NAS security context (ClearHoldingRanUe), and the registration continues
// on the stored UE context: the old NG-RAN node gets exactly one UE CONTEXT RELEASE COMMAND, also when an earlier
// registration over a new connection was rejected after that release because the stored UE context was busy.
func TestHeldConnectionReleasedOnce(t *testing.T) {
	for _, tc := range []struct {
		name          string
		rejectedFirst bool
	}{{"registration", false}, {"registration after a rejected one", true}} {
		t.Run(tc.name, func(t *testing.T) {
			previousConfig := factory.AmfConfig
			factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
			t.Cleanup(func() { factory.AmfConfig = previousConfig })
			_, err := consumer.NewConsumer(nil)
			require.NoError(t, err)
			peers := newCorePeers(t, victimSupi)
			NewAmfContext(amf_context.GetSelf())
			amf_context.GetSelf().NrfUri = peers.URL
			stored := registeredVictim(t, peers)
			old := newAir(t, models.AccessType_3_GPP_ACCESS)
			oldRanUe, err := old.ran.NewRanUe(1)
			require.NoError(t, err)
			stored.AttachRanUe(oldRanUe)

			register := func(uplinkCount uint8) *air {
				a := newAir(t, models.AccessType_3_GPP_ACCESS)
				request := bindingRegistrationRequest(ie.RegType_InitialReg, bindingGuti)
				ueSecurity := bindingUESecurity()
				ueSecurity.UplinkCount.Set(0, uplinkCount)
				pdu, marshalErr := nas_message.Marshal(request, ueSecurity, nas_message.SecHdrTypeIntegrityProtected)
				require.NoError(t, marshalErr)
				a.initialUEMessage(pdu, bindingFiveGSTmsi, true)
				require.Same(t, stored, a.ranUe.GetHoldingAmfUe(), "old connection not held")
				newUe := a.ranUe.GetAmfUe()
				require.NotSame(t, stored, newUe)
				t.Cleanup(newUe.Remove)
				require.NotNil(t, a.authenticate(akaResStar))
				a.ueSec.UplinkCount.Set(0, 0)
				a.uplink(a.protected(&nas_message.SecModeComplete{
					NASMsgCntr: &ie.NASMsgCntr{Contents: plainNas(t, request)},
				}, nas_message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx))
				return a
			}
			uplinkCount := uint8(5)
			if tc.rejectedFirst {
				// A procedure runs on the stored UE context, so the registration is rejected (#22).
				stored.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Authentication)
				register(uplinkCount)
				require.Same(t, oldRanUe, stored.GetRanUe(models.AccessType_3_GPP_ACCESS), "old connection not left")
				stored.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Registered)
				uplinkCount++
			}
			a := register(uplinkCount)

			require.Same(t, a.ranUe, stored.RanUe[models.AccessType_3_GPP_ACCESS],
				"registration not on the stored context")
			procedures, _ := old.sent()
			require.Equal(t, []string{sentRelease}, procedures, "old connection")
		})
	}
}
