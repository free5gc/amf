package sbi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	amf_context "github.com/free5gc/amf/internal/context"
	common "github.com/free5gc/amf/internal/gmm/common"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/internal/sbi/processor"
	"github.com/free5gc/amf/pkg/factory"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

// No production hooks: all NF requests use the generated clients and an HTTP server.
// These tests deliberately do not run in parallel: the AMF context is a singleton.
type issue1321App struct{ c *consumer.Consumer }

func (*issue1321App) SetLogEnable(bool)                {}
func (*issue1321App) SetLogLevel(string)               {}
func (*issue1321App) SetReportCaller(bool)             {}
func (*issue1321App) Start()                           {}
func (*issue1321App) Terminate()                       {}
func (*issue1321App) Context() *amf_context.AMFContext { return amf_context.GetSelf() }
func (*issue1321App) Config() *factory.Config {
	return &factory.Config{Configuration: &factory.Configuration{}}
}
func (a *issue1321App) Consumer() *consumer.Consumer  { return a.c }
func (*issue1321App) Processor() *processor.Processor { return &processor.Processor{} }

type issue1321Fixture struct {
	ue            *amf_context.AmfUe
	server        *Server
	nf            *httptest.Server
	mu            sync.Mutex
	calls         []string
	releaseStatus int
	releaseHook   func()
}

func newIssue1321Fixture(t *testing.T) *issue1321Fixture {
	t.Helper()
	self := amf_context.GetSelf()
	guamis, oauth := self.ServedGuamiList, self.OAuth2Required.Load()
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	self.OAuth2Required.Store(false)
	t.Cleanup(func() { self.ServedGuamiList = guamis; self.OAuth2Required.Store(oauth) })
	f := &issue1321Fixture{releaseStatus: http.StatusNoContent}
	f.nf = httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		hook, status := f.releaseHook, f.releaseStatus
		f.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/release") {
			if hook != nil {
				hook()
			}
			if status != http.StatusNoContent {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(status)
				body := `{"status":500,"cause":"SYSTEM_FAILURE","detail":"injected SMF failure"}`
				if _, writeErr := w.Write([]byte(body)); writeErr != nil {
					t.Error(writeErr)
				}
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}), &http2.Server{}))
	t.Cleanup(f.nf.Close)
	a := &issue1321App{}
	var err error
	a.c, err = consumer.NewConsumer(a)
	require.NoError(t, err)
	f.server = &Server{ServerAmf: a}
	f.ue = self.NewAmfUe("imsi-208930000001321")
	f.ue.T3512Value = 0 // Detaching a test connection must not start a mobile-reachable timer.
	f.ue.SdmSubscriptionId = "issue1321-sdm"
	f.ue.NudmSDMUri = f.nf.URL
	f.ue.PolicyAssociationId = "issue1321-policy"
	f.ue.AmPolicyAssociation = &models.Pcf_AMPolCtrl_PolicyAssociation{}
	f.ue.PcfUri = f.nf.URL
	t.Cleanup(func() { f.ue.Remove() })
	return f
}

func (f *issue1321Fixture) session(id int32, access models.AccessType) *amf_context.SmContext {
	sm := amf_context.NewSmContext(id)
	sm.SetAccessType(access)
	sm.SetSmfUri(f.nf.URL)
	sm.SetSmContextRef(fmt.Sprint(id))
	f.ue.StoreSmContext(id, sm)
	return sm
}

func (f *issue1321Fixture) connect(t *testing.T, access models.AccessType) *amf_context.RanUe {
	t.Helper()
	ran := amf_context.GetSelf().NewAmfRan(&ngaptesting.SctpConnStub{})
	ran.AnType = access
	t.Cleanup(func() { amf_context.GetSelf().AmfRanPool.Delete(ran.Conn) })
	ru, err := ran.NewRanUe(1)
	require.NoError(t, err)
	common.AttachRanUeToAmfUeAndReleaseOldIfAny(f.ue, ru)
	return ru
}

func (f *issue1321Fixture) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *issue1321Fixture) notify(
	t *testing.T,
	access models.AccessType,
	reason models.Udm_UECM_DeregistrationReason,
) int {
	t.Helper()
	body, err := json.Marshal(models.Udm_UECM_DeregistrationData{AccessType: access, DeregReason: reason})
	require.NoError(t, err)
	router := gin.New()
	// The legacy callback URI is intentionally retained, including the real HTTP handler.
	router.POST(factory.AmfCallbackResUriPrefix+"/deregistration/:ueid", f.server.HTTPHandleDeregistrationNotification)
	req := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		factory.AmfCallbackResUriPrefix+"/deregistration/"+f.ue.Supi,
		bytes.NewReader(body),
	)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec.Code
}

func issue1321Other(access models.AccessType) models.AccessType {
	if access == models.AccessType_3_GPP_ACCESS {
		return models.AccessType_NON_3_GPP_ACCESS
	}
	return models.AccessType_3_GPP_ACCESS
}

func issue1321AssertShared(
	t *testing.T,
	f *issue1321Fixture,
	guti string,
	tmsi int32,
	policy *models.Pcf_AMPolCtrl_PolicyAssociation,
) {
	t.Helper()
	assert.Equal(t, "issue1321-sdm", f.ue.SdmSubscriptionId, "Other needs the shared SDM subscription")
	assert.Equal(t, "issue1321-policy", f.ue.PolicyAssociationId)
	assert.Same(t, policy, f.ue.AmPolicyAssociation)
	assert.Equal(t, guti, f.ue.GetGuti())
	assert.Equal(t, tmsi, f.ue.GetTmsi())
	pooled, ok := amf_context.GetSelf().AmfUeFindBySupi(f.ue.Supi)
	assert.True(t, ok, "Other RM-REGISTERED needs UePool even when CM-IDLE")
	assert.Same(t, f.ue, pooled)
}

// TS 23.502 4.2.2.2.2: old-AMF cleanup applies to the corresponding access.
func TestIssue1321InitialRegistrationAccessIsolation(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, targetConnected := range []bool{true, false} {
			for _, otherConnected := range []bool{true, false} {
				t.Run(
					fmt.Sprintf("%s/targetConnected=%t/otherConnected=%t", target, targetConnected, otherConnected),
					func(t *testing.T) {
						f := newIssue1321Fixture(t)
						other := issue1321Other(target)
						f.ue.State[target].Set(amf_context.Registered)
						f.ue.State[other].Set(amf_context.Registered)
						var targetRan, otherRan *amf_context.RanUe
						if targetConnected {
							targetRan = f.connect(t, target)
						}
						if otherConnected {
							otherRan = f.connect(t, other)
						}
						f.session(1, target)
						otherSM := f.session(2, other)
						// Existing paging transport is 3GPP only; do not invent a reverse producer.
						if other == models.AccessType_3_GPP_ACCESS {
							f.ue.SetOnGoing(other, &amf_context.OnGoing{Procedure: amf_context.OnGoingProcedurePaging})
							f.ue.StartT3513(
								factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4},
								func(int32) {},
								func() {},
								amf_context.SingleAccessTimerScope(models.AccessType_3_GPP_ACCESS, nil),
							)
						}
						guti, tmsi, policy := f.ue.GetGuti(), f.ue.GetTmsi(), f.ue.AmPolicyAssociation
						assert.Equal(
							t,
							http.StatusNoContent,
							f.notify(t, target, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION),
						)
						assert.Equal(t, amf_context.Deregistered, f.ue.State[target].Current(), "Target must retire, including CM-IDLE")
						assert.Equal(t, amf_context.Registered, f.ue.State[other].Current())
						_, exists := f.ue.SmContextFindByPDUSessionID(1)
						assert.False(t, exists)
						sm, exists := f.ue.SmContextFindByPDUSessionID(2)
						assert.True(t, exists)
						assert.Same(t, otherSM, sm)
						assert.Same(t, otherRan, f.ue.GetRanUe(other))
						assert.Equal(t, otherConnected, f.ue.CmConnect(other))
						if targetRan != nil {
							assert.False(t, f.ue.CmConnect(target), "retired Target must be detached from AMF ownership")
							messages := targetRan.Ran.Conn.(*ngaptesting.SctpConnStub).MsgList
							if assert.Len(t, messages, 1, "connected Target needs NGAP release") {
								msg, err := ngapMessage.Parse(messages[0])
								require.NoError(t, err)
								command, ok := msg.(*ngapMessage.UEContextReleaseCommand)
								require.True(t, ok)
								cause, ok := command.Cause.Choice.(*ngapType.CauseRadioNetwork)
								require.True(t, ok)
								assert.EqualValues(t, 44, cause.Value)
							}
						}
						if other == models.AccessType_3_GPP_ACCESS {
							assert.NotNil(t, f.ue.T3513, "Other access timer must survive Target retirement")
							assert.Equal(t, amf_context.OnGoingProcedurePaging, f.ue.OnGoing(other).Procedure)
						}
						issue1321AssertShared(t, f, guti, tmsi, policy)
						assert.Equal(
							t,
							[]string{"POST /nsmf-pdusession/v1/sm-contexts/1/release"},
							f.requests(),
							"no SDM/PCF deletion while Other remains registered",
						)
					},
				)
			}
		}
	}
}

func TestIssue1321LastAccessCleanupLegacyURI(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(target), func(t *testing.T) {
			f := newIssue1321Fixture(t)
			f.ue.State[target].Set(amf_context.Registered)
			f.session(1, target)
			assert.Equal(
				t,
				http.StatusNoContent,
				f.notify(t, target, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION),
			)
			_, exists := amf_context.GetSelf().AmfUeFindBySupi(f.ue.Supi)
			assert.False(t, exists)
			assert.Zero(t, f.ue.GetTmsi())
			assert.Empty(t, f.ue.SdmSubscriptionId)
			assert.Empty(t, f.ue.PolicyAssociationId)
			assert.Len(t, f.requests(), 3)
			assert.Contains(t, f.requests(), "DELETE /nudm-sdm/v2/"+f.ue.Supi+"/sdm-subscriptions/issue1321-sdm")
			assert.Contains(t, f.requests(), "DELETE /npcf-am-policy-control/v1/policies/issue1321-policy")
		})
	}
}

func TestIssue1321OtherReasonsPreserveOther(t *testing.T) {
	reasons := []models.Udm_UECM_DeregistrationReason{
		models.Udm_UECM_DeregistrationReason_UE_REGISTRATION_AREA_CHANGE,
		models.Udm_UECM_DeregistrationReason_SUBSCRIPTION_WITHDRAWN,
		models.Udm_UECM_DeregistrationReason_5_GS_TO_EPS_MOBILITY,
		models.Udm_UECM_DeregistrationReason_5_GS_TO_EPS_MOBILITY_UE_INITIAL_REGISTRATION,
		models.Udm_UECM_DeregistrationReason_REREGISTRATION_REQUIRED,
		models.Udm_UECM_DeregistrationReason_SMF_CONTEXT_TRANSFERRED,
		models.Udm_UECM_DeregistrationReason_DUPLICATE_PDU_SESSION,
		models.Udm_UECM_DeregistrationReason_DISASTER_CONDITION_TERMINATED,
	}
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, reason := range reasons {
			t.Run(string(target)+"/"+string(reason), func(t *testing.T) {
				f := newIssue1321Fixture(t)
				other := issue1321Other(target)
				f.ue.State[target].Set(amf_context.Registered)
				f.ue.State[other].Set(amf_context.Registered)
				sm := f.session(2, other)
				ran := f.connect(t, other)
				guti, tmsi, policy := f.ue.GetGuti(), f.ue.GetTmsi(), f.ue.AmPolicyAssociation
				// Only containment is asserted; this does not claim reason-specific protocol support.
				f.notify(t, target, reason)
				actual, exists := f.ue.SmContextFindByPDUSessionID(2)
				assert.True(t, exists)
				assert.Same(t, sm, actual)
				assert.Same(t, ran, f.ue.GetRanUe(other))
				assert.Equal(t, amf_context.Registered, f.ue.State[other].Current())
				issue1321AssertShared(t, f, guti, tmsi, policy)
				assert.Empty(t, f.requests(), "no Other SMF or shared resource deletion")
			})
		}
	}
}

func TestIssue1321InvalidAccessIsNonDestructive(t *testing.T) {
	for _, access := range []models.AccessType{"", "INVALID_ACCESS"} {
		t.Run(string(access), func(t *testing.T) {
			f := newIssue1321Fixture(t)
			f.ue.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Registered)
			sm := f.session(1, models.AccessType_3_GPP_ACCESS)
			guti, tmsi, policy := f.ue.GetGuti(), f.ue.GetTmsi(), f.ue.AmPolicyAssociation
			assert.Equal(
				t,
				http.StatusBadRequest,
				f.notify(t, access, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION),
			)
			actual, exists := f.ue.SmContextFindByPDUSessionID(1)
			assert.True(t, exists)
			assert.Same(t, sm, actual)
			assert.Empty(t, f.requests())
			issue1321AssertShared(t, f, guti, tmsi, policy)
		})
	}
}

func TestIssue1321SMFReleaseFailurePreservesOther(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(target), func(t *testing.T) {
			f := newIssue1321Fixture(t)
			f.releaseStatus = http.StatusInternalServerError
			other := issue1321Other(target)
			f.ue.State[target].Set(amf_context.Registered)
			f.ue.State[other].Set(amf_context.Registered)
			f.session(1, target)
			otherSM := f.session(2, other)
			guti, tmsi, policy := f.ue.GetGuti(), f.ue.GetTmsi(), f.ue.AmPolicyAssociation
			assert.Equal(
				t,
				http.StatusInternalServerError,
				f.notify(t, target, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION),
				"remote failure must not be reported as success",
			)
			actual, exists := f.ue.SmContextFindByPDUSessionID(2)
			assert.True(t, exists)
			assert.Same(t, otherSM, actual)
			issue1321AssertShared(t, f, guti, tmsi, policy)
			assert.Equal(t, []string{"POST /nsmf-pdusession/v1/sm-contexts/1/release"}, f.requests())
			// Approved policy: local retirement may finish despite remote failure; do not confuse this with remote success.
			_, exists = f.ue.SmContextFindByPDUSessionID(1)
			assert.False(t, exists)
			assert.Equal(t, amf_context.Deregistered, f.ue.State[target].Current())
		})
	}
}

func TestIssue1321SMFResponseKeepsReplacement(t *testing.T) {
	f := newIssue1321Fixture(t)
	old := f.session(1, models.AccessType_3_GPP_ACCESS)
	entered, respond := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.releaseHook = func() { once.Do(func() { close(entered) }); <-respond }
	t.Cleanup(func() { once.Do(func() { close(entered) }) })
	done := make(chan error, 1)
	go func() {
		problem, err := f.server.Consumer().SendReleaseSmContextRequest(f.ue, old, nil, "", nil)
		if problem != nil {
			err = fmt.Errorf("%+v", problem)
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(respond)
		t.Fatal("SMF request did not reach barrier")
	}
	replacement := amf_context.NewSmContext(1)
	replacement.SetAccessType(models.AccessType_NON_3_GPP_ACCESS)
	f.ue.StoreSmContext(1, replacement)
	close(respond)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("release did not finish")
	}
	actual, exists := f.ue.SmContextFindByPDUSessionID(1)
	assert.True(t, exists, "late success may delete only the captured pointer")
	assert.Same(t, replacement, actual)
}

func TestIssue1321DuplicateNotificationIsIdempotent(t *testing.T) {
	f := newIssue1321Fixture(t)
	target, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
	f.ue.State[target].Set(amf_context.Registered)
	f.ue.State[other].Set(amf_context.Registered)
	f.session(1, target)
	otherSM := f.session(2, other)
	for i := 0; i < 2; i++ {
		assert.Equal(
			t,
			http.StatusNoContent,
			f.notify(t, target, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION),
			"notification %d",
			i+1,
		)
	}
	actual, exists := f.ue.SmContextFindByPDUSessionID(2)
	assert.True(t, exists)
	assert.Same(t, otherSM, actual)
	assert.Equal(t, []string{"POST /nsmf-pdusession/v1/sm-contexts/1/release"}, f.requests())
}

func TestIssue1321TargetPagingProcedureRetires(t *testing.T) {
	f := newIssue1321Fixture(t)
	target, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
	f.ue.State[target].Set(amf_context.Registered)
	f.ue.State[other].Set(amf_context.Registered)
	f.ue.SetOnGoing(target, &amf_context.OnGoing{Procedure: amf_context.OnGoingProcedurePaging})
	f.ue.StartT3513(
		factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4},
		func(int32) {},
		func() {},
		amf_context.SingleAccessTimerScope(models.AccessType_3_GPP_ACCESS, nil),
	)
	f.notify(t, target, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION)
	assert.Nil(t, f.ue.T3513, "retired Target paging timer stops")
	assert.Equal(
		t,
		amf_context.OnGoingProcedureNothing,
		f.ue.OnGoing(target).Procedure,
		"Target must not retain a live paging procedure",
	)
	assert.Equal(t, amf_context.Deregistered, f.ue.State[target].Current())
	assert.Equal(t, amf_context.Registered, f.ue.State[other].Current())
}
