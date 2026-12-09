package message

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
)

const timerScopeT3550 = "T3550"

func TestGMMTimerProducerScopes(t *testing.T) {
	self := context.GetSelf()
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, kind := range []string{"T3570", "Authentication", "SecurityMode", "T3555", timerScopeT3550} {
			t.Run(string(access)+"/"+kind, func(t *testing.T) {
				ue, _ := newRetransmissionTestUe(t, true)
				oldRan := ue.GetRanUe(models.AccessType_3_GPP_ACCESS)
				ue.DetachRanUe(models.AccessType_3_GPP_ACCESS, oldRan)
				oldRan.Ran.AnType = access
				oldRan.InitialContextSetup = true
				ue.AttachRanUe(oldRan)
				var cfg *factory.TimerValue
				var field **context.Timer
				switch kind {
				case "T3570":
					cfg = &self.T3570Cfg
					field = &ue.T3570
				case "Authentication", "SecurityMode":
					cfg = &self.T3560Cfg
					field = &ue.T3560
				case "T3555":
					cfg = &self.T3555Cfg
					field = &ue.T3555
				case timerScopeT3550:
					cfg = &self.T3550Cfg
					field = &ue.T3550
				}
				saved := *cfg
				*cfg = factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4}
				t.Cleanup(func() { *cfg = saved })
				switch kind {
				case "T3570":
					SendIdentityRequest(oldRan, access, ie.IdType_5GS_IMEI)
				case "Authentication":
					SendAuthenticationRequest(oldRan)
				case "SecurityMode":
					ue.UESecurityCapability = ie.UESecCapability{Length: 2}
					SendSecurityModeCommand(oldRan, access, false, "")
				case "T3555":
					SendConfigurationUpdateCommand(ue, access, &context.ConfigurationUpdateCommandFlags{NeedGUTI: true})
				case timerScopeT3550:
					SendRegistrationAccept(ue, access, nil, nil, nil, nil, nil)
				}
				timer, scope, known := ue.TimerScopeSnapshot(field)
				require.True(t, known)
				require.NotNil(t, timer)
				assert.Equal(t, access, scope.RequiredAccess)
				assert.Equal(t, context.AccessMaskFor(access), scope.AffectedAccess)
				assert.Same(t, oldRan, scope.RanUe)
				if kind == timerScopeT3550 {
					require.NoError(t, ue.PreflightAccessTimers(access))
					assert.True(t, ue.RegistrationAcceptSent())
				}
			})
		}
	}
}

func TestT3522ProducerAffectedMask(t *testing.T) {
	self := context.GetSelf()
	saved := self.T3522Cfg
	self.T3522Cfg = factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4}
	t.Cleanup(func() { self.T3522Cfg = saved })
	for _, required := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, affected := range []uint8{ie.AccessType_3gpp, ie.AccessType_Non3gpp, ie.AccessType_3gppAndNon3gpp} {
			t.Run(string(required)+"/"+string(rune(affected+'0')), func(t *testing.T) {
				ue, _ := newRetransmissionTestUe(t, true)
				ran := ue.GetRanUe(models.AccessType_3_GPP_ACCESS)
				ue.DetachRanUe(models.AccessType_3_GPP_ACCESS, ran)
				ran.Ran.AnType = required
				ue.AttachRanUe(ran)
				SendDeregistrationRequest(ran, affected, false, 0)
				timer, scope, known := ue.TimerScopeSnapshot(&ue.T3522)
				require.True(t, known)
				require.NotNil(t, timer)
				assert.Equal(t, required, scope.RequiredAccess)
				assert.Equal(t, context.AccessMask(affected), scope.AffectedAccess)
				assert.Same(t, ran, scope.RanUe)
			})
		}
	}
}
