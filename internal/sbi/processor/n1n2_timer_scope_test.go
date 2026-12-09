package processor

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

func TestN1N2ProducerTimerScopes(t *testing.T) {
	self := context.GetSelf()
	oldPaging, oldNotification := self.T3513Cfg, self.T3565Cfg
	self.T3513Cfg = factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4}
	self.T3565Cfg = self.T3513Cfg
	t.Cleanup(func() { self.T3513Cfg = oldPaging; self.T3565Cfg = oldNotification })
	for _, tc := range []struct {
		name      string
		affected  models.AccessType
		connected bool
	}{
		{"paging 3GPP", models.AccessType_3_GPP_ACCESS, false},
		{"cross access paging", models.AccessType_NON_3_GPP_ACCESS, false},
		{"cross access notification", models.AccessType_NON_3_GPP_ACCESS, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue, ran := newN1N2TestUe(t)
			conn := &ngaptesting.SctpConnStub{}
			ran.Ran.Conn = conn
			tai := models.Tai{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, Tac: "000001"}
			slice := models.Snssai{Sst: 1, Sd: "010203"}
			ran.Ran.SupportedTAList = []context.SupportedTAI{{Tai: tai, SNssaiList: []models.Snssai{slice}}}
			self.AmfRanPool.Store(conn, ran.Ran)
			t.Cleanup(func() { self.AmfRanPool.Delete(conn) })
			ue.RegistrationArea[models.AccessType_3_GPP_ACCESS] = []models.Tai{tai}
			ue.RegistrationArea[tc.affected] = []models.Tai{tai}
			t.Cleanup(ue.StopAll5GSMMTimers)
			sm, ok := ue.SmContextFindByPDUSessionID(1)
			require.True(t, ok)
			sm.SetAccessType(tc.affected)
			sm.SetSnssai(slice)
			ue.DetachRanUe(models.AccessType_3_GPP_ACCESS, ran)
			if tc.connected {
				ue.AttachRanUe(ran)
				ue.SecurityContextAvailable = true
			}
			ue.State[models.AccessType_3_GPP_ACCESS].Set(context.Registered)
			ue.State[tc.affected].Set(context.Registered)
			p := &Processor{}
			response, _, problem, transferErr := p.N1N2MessageTransferProcedure(ue.Supi, "", newPduResSetupReq())
			require.Nil(t, problem)
			require.Nil(t, transferErr)
			require.NotNil(t, response)
			field := &ue.T3513
			if tc.connected {
				field = &ue.T3565
			}
			timer, scope, known := ue.TimerScopeSnapshot(field)
			require.True(t, known)
			require.NotNil(t, timer)
			assert.Equal(t, models.AccessType_3_GPP_ACCESS, scope.RequiredAccess)
			assert.Equal(t, context.AccessMaskFor(tc.affected), scope.AffectedAccess)
			require.NotNil(t, scope.Pending)
			assert.Same(t, ue.PendingN1N2Message(), scope.Pending)
			if tc.connected {
				assert.Same(t, ran, scope.RanUe)
			}
		})
	}
}
