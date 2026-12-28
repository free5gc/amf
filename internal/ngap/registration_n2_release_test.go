package ngap

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

func TestRegistrationN2ReleasePreservesUeContext(t *testing.T) {
	for _, tc := range []struct {
		name       string
		state      fsm.StateType
		pending    bool
		reallocate bool
		retain     bool
	}{
		{"initial registration accept", context.ContextSetup, true, false, true},
		{"mobility registration accept with old GUTI", context.ContextSetup, true, true, true},
		{"context setup before registration accept", context.ContextSetup, false, false, false},
		{"already registered", context.Registered, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				amfSelf := context.GetSelf()
				NewAmfContext(amfSelf)
				conn := new(ngaptesting.SctpConnStub)
				ran := NewAmfRan(conn)
				ranUe, err := ran.NewRanUe(1)
				require.NoError(t, err)
				ue := amfSelf.NewAmfUe("imsi-208930000001726")
				defer ue.Remove()
				ue.SecurityContextAvailable = true
				ue.AttachRanUe(ranUe)
				ue.State[ran.AnType].Set(tc.state)

				var oldGuti string
				if tc.reallocate {
					oldGuti = ue.GetGuti()
					ue.GutiSignalled = true
					amfSelf.ReallocateGuti(ue, oldGuti)
					require.True(t, ue.HasOldGuti())
				}
				newGuti := ue.GetGuti()
				if tc.pending {
					ue.StartT3550(factory.TimerValue{
						Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4,
					}, func(int32, func() bool) {}, func() {})
					require.True(t, ue.HasT3550())
				}

				dispatchMain(ran, &ngapMessage.UEContextReleaseRequest{
					AMFUENGAPID: &ngapType.AMFUENGAPID{Value: ranUe.AmfUeNgapId},
					RANUENGAPID: &ngapType.RANUENGAPID{Value: ranUe.RanUeNgapId},
					Cause: &ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{
						Value: ngapType.CauseRadioNetworkPresentUserInactivity,
					}},
				}, nil)
				require.Len(t, conn.MsgList, 1)
				command, err := ngapMessage.Parse(conn.MsgList[0])
				require.NoError(t, err)
				require.IsType(t, &ngapMessage.UEContextReleaseCommand{}, command)
				t.Logf("release_action=%d state=%s new_guti=%s old_guti=%s",
					ranUe.ReleaseAction, ue.State[ran.AnType].Current(), newGuti, oldGuti)

				dispatchMain(ran, &ngapMessage.UEContextReleaseComplete{
					AMFUENGAPID: &ngapType.AMFUENGAPID{Value: ranUe.AmfUeNgapId},
					RANUENGAPID: &ngapType.RANUENGAPID{Value: ranUe.RanUeNgapId},
				}, nil)
				synctest.Wait()
				pooled, found := amfSelf.AmfUeFindBySupi(ue.Supi)
				newMatch, newFound := amfSelf.AmfUeFindByGuti(newGuti)
				t.Logf("after_release_complete: local_context=%t new_guti_resolves=%t T3550=%t",
					found, newFound, ue.HasT3550())
				assert.Equal(t, tc.retain, found)
				assert.Equal(t, tc.retain, newFound)
				assert.False(t, ue.HasT3550())
				assert.Nil(t, ue.GetRanUe(models.AccessType_3_GPP_ACCESS))
				if tc.retain && found {
					assert.Same(t, ue, pooled)
					assert.Same(t, ue, newMatch)
					assert.True(t, ue.State[ran.AnType].Is(context.Registered))
					assert.True(t, ue.SecurityContextAvailable)
				}
				if oldGuti != "" {
					oldMatch, oldFound := amfSelf.AmfUeFindByGuti(oldGuti)
					t.Logf("old_guti_resolves=%t", oldFound)
					assert.True(t, oldFound)
					if oldFound {
						assert.Same(t, ue, oldMatch)
					}
				}
			})
		})
	}
}
