package gmm

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	business "github.com/free5gc/amf/internal/metrics/business"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
	"github.com/free5gc/util/metrics/utils"
)

func retirementMetricsChild(t *testing.T) bool {
	t.Helper()
	const marker = "AMF_ACCESS_RETIREMENT_METRICS_CHILD"
	if os.Getenv(marker) == t.Name() {
		return true
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v")
	cmd.Env = append(os.Environ(), marker+"="+t.Name())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("retirement child: %v\n%s", err, out)
	}
	return false
}

func retirementOther(a models.AccessType) models.AccessType {
	if a == models.AccessType_3_GPP_ACCESS {
		return models.AccessType_NON_3_GPP_ACCESS
	}
	return models.AccessType_3_GPP_ACCESS
}

var retirementTimerCfg = factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4}

type retirementFixture struct {
	ue                    *amf_context.AmfUe
	target, other         models.AccessType
	source, otherState    fsm.StateType
	targetRan, otherRan   *amf_context.RanUe
	conns                 []*ngaptesting.SctpConnStub
	targetSM, otherSM     *amf_context.SmContext
	request               *nas_message.RegReq
	auth                  *models.Ausf_UEAU_UEAuthenticationCtx
	cm, connectivity, pdu *prometheus.GaugeVec
	releases              *prometheus.CounterVec
	entered, otherEntered time.Time
	otherTimer            **amf_context.Timer
	otherTimerPtr         *amf_context.Timer
	guti                  string
	tmsi                  int32
}

func newRetirementFixture(
	t *testing.T,
	target models.AccessType,
	source, otherState fsm.StateType,
	connected, otherConnected, fence bool,
) *retirementFixture {
	t.Helper()
	f := &retirementFixture{target: target, other: retirementOther(target), source: source, otherState: otherState}
	business.GetGMMStatesHandlerMetrics("retirement")
	f.cm = business.GetUECMHandlerMetrics("retirement")[0].(*prometheus.GaugeVec)
	f.connectivity = business.GetUEHandlerMetrics("retirement")[0].(*prometheus.GaugeVec)
	pdu := business.GetPDUHandlerMetrics("retirement")
	f.pdu = pdu[0].(*prometheus.GaugeVec)
	f.releases = pdu[1].(*prometheus.CounterVec)
	utils.EnableBusinessMetrics()
	business.EnableGmmStateMetrics()
	business.EnableUeCmMetrics()
	business.EnableUeConnectivityMetrics()
	business.EnablePduMetrics()
	self := amf_context.GetSelf()
	guamis := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = guamis })
	f.ue = self.NewAmfUe("imsi-208930000001324")
	f.ue.T3512Value = 0
	if fence {
		f.ue.RegistrationMu.Lock()
		f.ue.EnableTimerCallbackFenceLocked()
		f.ue.RegistrationMu.Unlock()
	}
	t.Cleanup(func() {
		f.ue.Remove()
		for _, ran := range []*amf_context.RanUe{f.targetRan, f.otherRan} {
			if ran != nil {
				if removeErr := ran.Remove(); removeErr != nil {
					t.Error(removeErr)
				}
			}
		}
	})
	// Seed valid initial accounting without invoking transient Entry callbacks,
	// which would start real NAS/NF procedures. Retirement itself uses the real FSM.
	f.entered = time.Now().Add(-2 * time.Second)
	f.otherEntered = time.Now().Add(-time.Hour)
	for _, v := range []struct {
		access    models.AccessType
		state     fsm.StateType
		connected bool
		entered   time.Time
	}{{f.target, source, connected, f.entered}, {f.other, otherState, otherConnected, f.otherEntered}} {
		f.ue.State[v.access].Set(v.state)
		f.ue.RecordGmmStateEntry(v.access, v.entered)
		if v.state != amf_context.Deregistered {
			business.IncrGmmStateGauge(string(v.access), string(v.state))
		}
		if v.connected {
			conn := &ngaptesting.SctpConnStub{}
			f.conns = append(f.conns, conn)
			ran := &amf_context.AmfRan{AnType: v.access, Conn: conn, Log: logger.NgapLog}
			ru, err := ran.NewRanUe(1)
			require.NoError(t, err)
			f.ue.AttachRanUe(ru)
			if v.access == f.target {
				f.targetRan = ru
			} else {
				f.otherRan = ru
			}
			f.ue.AnTypeFlags[v.access] = true
			business.IncrUeCmConnectedStateGauge(v.access)
			if v.state == amf_context.Registered {
				business.IncrUeConnectivityGauge(v.access)
			}
		} else if v.state != amf_context.Deregistered {
			f.ue.AnTypeFlags[v.access] = true
			business.IncrUeCmIdleStateGauge(v.access)
		}
		f.ue.RegistrationArea[v.access] = []models.Tai{{Tac: string(v.access)}}
		f.ue.AllowedNssai[v.access] = []models.Nssf_NSSel_AllowedSnssai{{}}
		f.ue.ReleaseCause[v.access] = &amf_context.CauseAll{}
		f.ue.UeCmRegistered[v.access] = true
	}
	f.ue.SecurityContextAvailable = true
	f.ue.ULCount.Set(1, 2)
	f.ue.DLCount.Set(3, 4)
	f.ue.RegistrationAcceptForNon3GPPAccess = []byte{9}
	f.ue.Kgnb = []byte{1}
	f.ue.Kn3iwf = []byte{2}
	f.ue.KnasEnc = [16]byte{3}
	f.ue.KnasInt = [16]byte{4}
	f.ue.Kamf = "keep-kamf"
	f.ue.NH = []byte{5}
	f.ue.NCC = 6
	f.ue.SdmSubscriptionId = "keep-sdm"
	f.ue.PolicyAssociationId = "keep-policy"
	f.guti, f.tmsi = f.ue.GetGuti(), f.ue.GetTmsi()
	f.targetSM = amf_context.NewSmContext(1)
	f.targetSM.SetAccessType(f.target)
	f.otherSM = amf_context.NewSmContext(2)
	f.otherSM.SetAccessType(f.other)
	f.ue.StoreSmContext(1, f.targetSM)
	f.ue.StoreSmContext(2, f.otherSM)
	// The shared slot belongs to Other, including authentication scratch data.
	f.request = &nas_message.RegReq{}
	f.auth = &models.Ausf_UEAU_UEAuthenticationCtx{}
	f.ue.SetRegistrationRequestForAccess(f.other, f.request)
	f.ue.AuthenticationCtx = f.auth
	f.ue.RegistrationType5GS = 1
	f.ue.IdentityRequestSendTimes = 2
	f.ue.SetOnGoing(f.target, &amf_context.OnGoing{Procedure: amf_context.OnGoingProcedureRegistration})
	f.ue.SetOnGoing(f.other, &amf_context.OnGoing{Procedure: amf_context.OnGoingProcedureRegistration, Ppi: 7})
	// A single slot cannot represent two concurrent authentication attempts. If
	// both would use T3560, Other owns the slot; this test does not repair BF-6.
	start := func(a models.AccessType, state fsm.StateType, ran *amf_context.RanUe) **amf_context.Timer {
		scope := amf_context.SingleAccessTimerScope(a, ran)
		switch state {
		case amf_context.Authentication, amf_context.SecurityMode:
			f.ue.StartT3560(retirementTimerCfg, func(int32) {}, func() {}, scope)
			return &f.ue.T3560
		case amf_context.ContextSetup:
			f.ue.StartT3550Scoped(scope, retirementTimerCfg, func(int32, func() bool) {}, func() {})
			f.ue.SetRegistrationAcceptResendWithRetryCount(func(int32) {}, scope)
			return &f.ue.T3550
		case amf_context.DeregistrationInitiated:
			f.ue.StartT3522(retirementTimerCfg, func(int32) {}, func() {}, scope)
			return &f.ue.T3522
		default:
			f.ue.StartT3555(retirementTimerCfg, func(int32) {}, func() {}, scope)
			return &f.ue.T3555
		}
	}
	// Registered has no mandatory target NAS procedure/timer.
	if source != amf_context.Registered && source != amf_context.Deregistered {
		start(f.target, source, f.targetRan)
	}
	f.otherTimer = start(f.other, otherState, f.otherRan)
	f.otherTimerPtr, _, _ = f.ue.TimerScopeSnapshot(f.otherTimer)
	return f
}

func gauge(t *testing.T, v *prometheus.GaugeVec, labels ...string) float64 {
	t.Helper()
	m := &dto.Metric{}
	require.NoError(t, v.WithLabelValues(labels...).Write(m))
	return m.GetGauge().GetValue()
}

func counter(t *testing.T, v *prometheus.CounterVec, labels ...string) float64 {
	t.Helper()
	m := &dto.Metric{}
	require.NoError(t, v.WithLabelValues(labels...).Write(m))
	return m.GetCounter().GetValue()
}

func histogram(t *testing.T, a models.AccessType, state fsm.StateType) *dto.Histogram {
	t.Helper()
	m := &dto.Metric{}
	o := business.GmmStateDurationHist.WithLabelValues(string(a), string(state)).(prometheus.Metric)
	require.NoError(t, o.Write(m))
	return m.GetHistogram()
}

func (f *retirementFixture) retire() (amf_context.AccessRetirementSnapshot, error) {
	f.ue.RegistrationMu.Lock()
	defer f.ue.RegistrationMu.Unlock()
	return RetireAccessLocked(f.ue, f.target)
}

func (f *retirementFixture) assertOther(t *testing.T) {
	t.Helper()
	assert.True(t, f.ue.State[f.other].Is(f.otherState))
	assert.Same(t, f.otherRan, f.ue.GetRanUe(f.other))
	assert.Same(t, f.request, f.ue.RegistrationRequest)
	assert.Same(t, f.auth, f.ue.AuthenticationCtx)
	assert.Equal(t, 2, f.ue.IdentityRequestSendTimes)
	assert.Equal(t, amf_context.OnGoingProcedureRegistration, f.ue.OnGoing(f.other).Procedure)
	assert.EqualValues(t, 7, f.ue.OnGoing(f.other).Ppi)
	timer, _, known := f.ue.TimerScopeSnapshot(f.otherTimer)
	assert.True(t, known)
	assert.Same(t, f.otherTimerPtr, timer)
	assert.Len(t, f.ue.AllowedNssai[f.other], 1)
	assert.Len(t, f.ue.RegistrationArea[f.other], 1)
	assert.NotNil(t, f.ue.ReleaseCause[f.other])
	assert.True(t, f.ue.UeCmRegistered[f.other])
	assert.Equal(t, f.otherEntered, f.ue.GmmStateEntryTime(f.other))
	connected := 0.0
	if f.otherRan != nil {
		connected = 1
	}
	assert.Equal(t, connected, gauge(t, f.cm, string(f.other), business.UE_CM_CONNECTED_VALUE))
	assert.Equal(t, 1-connected, gauge(t, f.cm, string(f.other), business.UE_CM_IDLE_VALUE))
	connectivity := 0.0
	if f.otherState == amf_context.Registered && f.otherRan != nil {
		connectivity = 1
	}
	assert.Equal(t, connectivity, gauge(t, f.connectivity, string(f.other)))
	assert.Equal(t, 1.0, gauge(t, business.GmmStateGauge, string(f.other), string(f.otherState)))
	assert.Zero(t, histogram(t, f.other, f.otherState).GetSampleCount())
	assert.Equal(t, "keep-sdm", f.ue.SdmSubscriptionId)
	assert.Equal(t, "keep-policy", f.ue.PolicyAssociationId)
	assert.Equal(t, f.guti, f.ue.GetGuti())
	assert.Equal(t, f.tmsi, f.ue.GetTmsi())
	pooled, ok := amf_context.GetSelf().AmfUeFindBySupi(f.ue.Supi)
	assert.True(t, ok)
	assert.Same(t, f.ue, pooled)
	for _, sm := range []*amf_context.SmContext{f.targetSM, f.otherSM} {
		actual, sessionExists := f.ue.SmContextFindByPDUSessionID(sm.PduSessionID())
		assert.True(t, sessionExists)
		assert.Same(t, sm, actual)
		assert.Equal(t, 1.0, gauge(t, f.pdu, string(sm.AccessType())))
		assert.Zero(t, counter(t, f.releases, string(sm.AccessType()), business.PDU_SESSION_RELEASE_EVENT))
	}
	assert.True(t, f.ue.SecurityContextAvailable)
	assert.EqualValues(t, 0x102, f.ue.ULCount.Get())
	assert.EqualValues(t, 0x304, f.ue.DLCount.Get())
	if f.other == models.AccessType_NON_3_GPP_ACCESS {
		assert.Equal(t, []byte{9}, f.ue.RegistrationAcceptForNon3GPPAccess)
	}
	assert.Equal(t, [16]byte{3}, f.ue.KnasEnc)
	assert.Equal(t, [16]byte{4}, f.ue.KnasInt)
	assert.Equal(t, "keep-kamf", f.ue.Kamf)
	assert.Equal(t, []byte{5}, f.ue.NH)
	assert.EqualValues(t, 6, f.ue.NCC)
	for _, conn := range f.conns {
		assert.Empty(t, conn.MsgList, "local retirement must send no NAS/NGAP")
	}
}

func TestAccessRetirementFSMAndAccounting(t *testing.T) {
	if !retirementMetricsChild(t) {
		return
	}
	var requests atomic.Int32
	nf := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(http.StatusNoContent) },
		),
	)
	defer nf.Close()
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, source := range []fsm.StateType{
			amf_context.Registered,
			amf_context.Authentication,
			amf_context.SecurityMode,
			amf_context.ContextSetup,
			amf_context.DeregistrationInitiated,
			amf_context.Deregistered,
		} {
			for _, connected := range []bool{false, true} {
				for _, otherConnected := range []bool{false, true} {
					name := string(target) + "/" + string(source)
					if connected {
						name += "/targetConnected"
					} else {
						name += "/targetIdle"
					}
					if otherConnected {
						name += "/otherConnected"
					} else {
						name += "/otherIdle"
					}
					t.Run(name, func(t *testing.T) {
						f := newRetirementFixture(t, target, source, amf_context.Registered, connected, otherConnected, true)
						f.ue.NudmUECMUri = nf.URL
						f.ue.NudmSDMUri = nf.URL
						f.ue.PcfUri = nf.URL
						f.targetSM.SetSmfUri(nf.URL)
						snapshot, err := f.retire()
						require.NoError(t, err)
						require.True(t, snapshot.LocalComplete)
						assert.Same(t, f.targetRan, snapshot.RanUe)
						assert.ElementsMatch(t, []*amf_context.SmContext{f.targetSM}, snapshot.SmContexts)
						assert.True(t, f.ue.State[target].Is(amf_context.Deregistered))
						assert.Nil(t, f.ue.GetRanUe(target))
						assert.Equal(t, amf_context.OnGoingProcedureNothing, f.ue.OnGoing(target).Procedure)
						if f.targetRan != nil {
							assert.Nil(t, f.targetRan.GetAmfUe())
							assert.Same(
								t,
								f.targetRan,
								amf_context.GetSelf().RanUeFindByAmfUeNgapID(f.targetRan.AmfUeNgapId),
								"pool/ID is retained for Phase4F",
							)
						}
						assert.Zero(t, gauge(t, f.cm, string(target), business.UE_CM_CONNECTED_VALUE))
						assert.Zero(t, gauge(t, f.cm, string(target), business.UE_CM_IDLE_VALUE))
						assert.Zero(t, gauge(t, f.connectivity, string(target)))
						assert.False(t, f.ue.AnTypeFlags[target])
						assert.Empty(t, f.ue.AllowedNssai[target])
						assert.Empty(t, f.ue.RegistrationArea[target])
						assert.Nil(t, f.ue.ReleaseCause[target])
						assert.False(t, f.ue.UeCmRegistered[target])
						if target == models.AccessType_3_GPP_ACCESS {
							assert.Nil(t, f.ue.Kgnb)
							assert.Equal(t, []byte{2}, f.ue.Kn3iwf)
						} else {
							assert.Nil(t, f.ue.Kn3iwf)
							assert.Equal(t, []byte{1}, f.ue.Kgnb)
						}
						expected := 0.0
						if source != amf_context.Deregistered {
							expected = 1
							assert.Zero(t, gauge(t, business.GmmStateGauge, string(target), string(source)))
							h := histogram(t, target, source)
							assert.EqualValues(t, 1, h.GetSampleCount())
							assert.GreaterOrEqual(t, h.GetSampleSum(), 1.0)
							assert.Less(t, h.GetSampleSum(), 600.0, "must not use the Other access's one-hour timestamp")
						}
						assert.Equal(
							t,
							expected,
							counter(t, business.GmmTransitionCounter, string(source), string(amf_context.Deregistered)),
						)
						assert.Zero(t, gauge(t, business.GmmStateGauge, string(target), string(amf_context.Deregistered)))
						f.assertOther(t)
						entered := f.ue.GmmStateEntryTime(target)
						again, err := f.retire()
						require.NoError(t, err)
						assert.True(t, again.LocalComplete)
						assert.Equal(t, entered, f.ue.GmmStateEntryTime(target))
						assert.Equal(
							t,
							expected,
							counter(t, business.GmmTransitionCounter, string(source), string(amf_context.Deregistered)),
						)
						assert.Zero(t, gauge(t, f.cm, string(target), business.UE_CM_IDLE_VALUE))
						if source != amf_context.Deregistered {
							assert.EqualValues(t, 1, histogram(t, target, source).GetSampleCount())
						}
						f.assertOther(t)
					})
				}
			}
		}
	}
	assert.Zero(t, requests.Load(), "dedicated event must not invoke other failure/NAS/NF procedures")
}

func TestEntryDoesNotClearOtherRegistration(t *testing.T) {
	if !retirementMetricsChild(t) {
		return
	}
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, otherConnected := range []bool{false, true} {
			for _, otherState := range []fsm.StateType{
				amf_context.Authentication,
				amf_context.SecurityMode,
				amf_context.ContextSetup,
				amf_context.DeregistrationInitiated,
			} {
				name := string(target) + "/" + string(otherState)
				if otherConnected {
					name += "/connected"
				} else {
					name += "/idle"
				}
				t.Run(name, func(t *testing.T) {
					f := newRetirementFixture(t, target, amf_context.Authentication, otherState, true, otherConnected, true)
					_, err := f.retire()
					require.NoError(t, err)
					f.assertOther(t)
					if otherState == amf_context.ContextSetup {
						assert.True(t, f.ue.RegistrationAcceptSent())
						resend, _ := f.ue.RegistrationAcceptResend()
						assert.NotNil(t, resend)
					}
				})
			}
		}
	}
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(target)+"/normal Registered Entry", func(t *testing.T) {
			f := newRetirementFixture(t, target, amf_context.ContextSetup, amf_context.ContextSetup, true, true, true)
			f.ue.RegistrationMu.Lock()
			err := GmmFSM.SendEvent(
				f.ue.State[target],
				ContextSetupSuccessEvent,
				fsm.ArgsType{ArgAmfUe: f.ue, ArgAccessType: target},
				logger.GmmLog,
			)
			f.ue.RegistrationMu.Unlock()
			require.NoError(t, err)
			assert.True(t, f.ue.State[target].Is(amf_context.Registered))
			f.assertOther(t)
			assert.True(t, f.ue.RegistrationAcceptSent())
		})
	}
}

func TestTargetRegistrationDataRetirement(t *testing.T) {
	if !retirementMetricsChild(t) {
		return
	}
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(target), func(t *testing.T) {
			f := newRetirementFixture(t, target, amf_context.ContextSetup, amf_context.Registered, true, false, true)
			f.ue.SetRegistrationRequestForAccess(target, &nas_message.RegReq{})
			f.ue.AuthenticationCtx = &models.Ausf_UEAU_UEAuthenticationCtx{}
			f.ue.RegistrationType5GS = 1
			f.ue.RequestIdentityType = 3
			f.ue.RegistrationAcceptForNon3GPPAccess = []byte{9}
			_, err := f.retire()
			require.NoError(t, err)
			assert.Nil(t, f.ue.RegistrationRequest)
			assert.Nil(t, f.ue.AuthenticationCtx)
			assert.Zero(t, f.ue.RegistrationType5GS)
			assert.Zero(t, f.ue.RequestIdentityType)
			if target == models.AccessType_NON_3_GPP_ACCESS {
				assert.Nil(t, f.ue.RegistrationAcceptForNon3GPPAccess)
			} else {
				assert.Equal(t, []byte{9}, f.ue.RegistrationAcceptForNon3GPPAccess)
			}
			timer, _, _ := f.ue.TimerScopeSnapshot(&f.ue.T3550)
			assert.Nil(t, timer)
			assert.False(t, f.ue.RegistrationAcceptSent())
		})
	}
}

func TestRetirementPreflightNonDestructive(t *testing.T) {
	if !retirementMetricsChild(t) {
		return
	}
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, kind := range []string{
			"mixed Both",
			"other using target",
			"unknown timer",
			"unknown registration",
			"stale registration",
			"invalid state",
			"disabled fence",
			"invalid access",
			"unknown deregistration",
		} {
			t.Run(string(target)+"/"+kind, func(t *testing.T) {
				f := newRetirementFixture(
					t,
					target,
					amf_context.Registered,
					amf_context.ContextSetup,
					true,
					true,
					kind != "disabled fence",
				)
				switch kind {
				case "mixed Both":
					f.ue.StartT3522(
						retirementTimerCfg,
						func(int32) {},
						func() {},
						amf_context.TimerScope{RequiredAccess: target, AffectedAccess: amf_context.AccessBoth},
					)
				case "other using target":
					f.ue.StartT3522(
						retirementTimerCfg,
						func(int32) {},
						func() {},
						amf_context.TimerScope{
							RequiredAccess: target,
							AffectedAccess: amf_context.AccessMaskFor(retirementOther(target)),
						},
					)
				case "unknown timer":
					f.ue.StartT3570(retirementTimerCfg, func(int32) {}, func() {})
				case "unknown registration":
					f.ue.SetRegistrationRequestForAccess("", f.request)
				case "stale registration":
					f.ue.RegistrationRequest = &nas_message.RegReq{}
				case "unknown deregistration":
					f.ue.DeregistrationTargetAccessType = uint8(amf_context.AccessMaskFor(target))
				case "invalid state":
					f.ue.State[target].Set("unsupported")
				}
				state := f.ue.State[target].Current()
				request := f.ue.RegistrationRequest
				fields := []**amf_context.Timer{&f.ue.T3522, &f.ue.T3550, &f.ue.T3560, &f.ue.T3570}
				before := make([]*amf_context.Timer, len(fields))
				for i, p := range fields {
					before[i], _, _ = f.ue.TimerScopeSnapshot(p)
				}
				var snapshot amf_context.AccessRetirementSnapshot
				var err error
				switch kind {
				case "invalid access":
					f.ue.RegistrationMu.Lock()
					snapshot, err = RetireAccessLocked(f.ue, "INVALID")
					f.ue.RegistrationMu.Unlock()
				case "disabled fence":
					legacy := &amf_context.AmfUe{State: map[models.AccessType]*fsm.State{
						target: fsm.NewState(amf_context.Registered),
					}}
					legacy.RegistrationMu.Lock()
					snapshot, err = RetireAccessLocked(legacy, target)
					legacy.RegistrationMu.Unlock()
					require.ErrorContains(t, err, "timer callback fence not integrated")
				default:
					snapshot, err = f.retire()
				}
				require.Error(t, err)
				assert.False(t, snapshot.LocalComplete)
				assert.Equal(t, state, f.ue.State[target].Current())
				assert.Same(t, f.targetRan, f.ue.GetRanUe(target))
				assert.Same(t, request, f.ue.RegistrationRequest)
				assert.Equal(t, 1.0, gauge(t, f.cm, string(target), business.UE_CM_CONNECTED_VALUE))
				assert.Equal(t, 1.0, gauge(t, f.connectivity, string(target)))
				assert.Equal(t, 1.0, gauge(t, business.GmmStateGauge, string(target), string(amf_context.Registered)))
				assert.Len(t, f.ue.RegistrationArea[target], 1)
				assert.NotNil(t, f.ue.ReleaseCause[target])
				assert.True(t, f.ue.UeCmRegistered[target])
				assert.Same(t, f.auth, f.ue.AuthenticationCtx)
				for i, p := range fields {
					actual, _, _ := f.ue.TimerScopeSnapshot(p)
					assert.Same(t, before[i], actual)
				}
				f.request = request
				f.assertOther(t)
				// A failed preflight must not leave the Target timer-admission bit blocked.
				f.ue.StartT3555(
					retirementTimerCfg,
					func(int32) {},
					func() {},
					amf_context.SingleAccessTimerScope(target, f.targetRan),
				)
				probe, _, known := f.ue.TimerScopeSnapshot(&f.ue.T3555)
				assert.True(t, known)
				assert.NotNil(t, probe)
			})
		}
	}
}

func TestExpectedRanUeDetachOwnership(t *testing.T) {
	if !retirementMetricsChild(t) {
		return
	}
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, kind := range []string{"slot replacement", "reverse owner"} {
			t.Run(string(target)+"/"+kind, func(t *testing.T) {
				f := newRetirementFixture(t, target, amf_context.Registered, amf_context.Registered, true, true, true)
				f.ue.RegistrationMu.Lock()
				f.ue.Lock.Lock()
				snapshot, err := f.ue.BeginAccessRetirementLocked(target)
				require.NoError(t, err)
				args := fsm.ArgsType{ArgAmfUe: f.ue, ArgAccessType: target}
				require.NoError(t, GmmFSM.SendEvent(f.ue.State[target], UdmAccessRetireEvent, args, logger.GmmLog))
				var replacement *amf_context.RanUe
				var reverseOwner *amf_context.AmfUe
				if kind == "slot replacement" {
					attached, proceed := make(chan *amf_context.RanUe, 1), make(chan struct{})
					go func() {
						<-proceed
						newRan, makeErr := f.targetRan.Ran.NewRanUe(2)
						if makeErr != nil {
							attached <- nil
							return
						}
						f.ue.RanUeMu.Lock()
						f.ue.RanUe[target] = newRan
						newRan.SetAmfUe(f.ue)
						f.ue.RanUeMu.Unlock()
						attached <- newRan
					}()
					// Deliberately bypass writer-G AND R admission to inject a corrupt replacement.
					// Raw attach rejection itself is verified by the Phase4D admission tests.
					close(proceed)
					replacement = <-attached
					require.NotNil(t, replacement)
				} else {
					reverseOwner = &amf_context.AmfUe{}
					t.Cleanup(func() { f.targetRan.SetAmfUe(f.ue) })
					f.targetRan.SetAmfUe(reverseOwner)
				}

				err = f.ue.FinishAccessRetirementLocked(&snapshot)
				f.ue.Lock.Unlock()
				f.ue.RegistrationMu.Unlock()
				require.Error(t, err)
				assert.False(t, snapshot.LocalComplete)
				if kind == "slot replacement" {
					assert.Same(t, replacement, f.ue.GetRanUe(target))
					assert.Same(t, f.ue, replacement.GetAmfUe())
				} else {
					assert.Same(t, f.targetRan, f.ue.GetRanUe(target))
					assert.Same(t, reverseOwner, f.targetRan.GetAmfUe())
				}
				assert.Equal(t, 1.0, gauge(t, f.cm, string(target), business.UE_CM_CONNECTED_VALUE))
				assert.NotNil(t, f.ue.ReleaseCause[target])
				f.assertOther(t)
			})
		}
	}
}
