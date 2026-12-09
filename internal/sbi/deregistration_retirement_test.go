package sbi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	ctx "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	common "github.com/free5gc/amf/internal/gmm/common"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

func callbackRequest(f *issue1321Fixture, body string) *httptest.ResponseRecorder {
	router := gin.New()
	router.POST(factory.AmfCallbackResUriPrefix+"/deregistration/:ueid", f.server.HTTPHandleDeregistrationNotification)
	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		factory.AmfCallbackResUriPrefix+"/deregistration/"+f.ue.Supi,
		strings.NewReader(body),
	)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func callbackAwait[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case result := <-c:
		return result
	case <-time.After(6 * time.Second):
		t.Fatal("callback barrier timeout")
		var zero T
		return zero
	}
}

func TestDeregistrationHTTPValidation(t *testing.T) {
	for _, body := range []string{
		`{`,
		`{}`,
		`{"accessType":"3GPP_ACCESS"}`,
		`{"accessType":"3GPP_ACCESS","deregReason":"UNKNOWN"}`,
		`{"accessType":"BAD","deregReason":"UE_INITIAL_REGISTRATION"}`,
	} {
		t.Run(body, func(t *testing.T) {
			f := newIssue1321Fixture(t)
			sm := f.session(1, models.AccessType_3_GPP_ACCESS)
			rec := callbackRequest(f, body)
			require.Equal(t, 400, rec.Code)
			require.Contains(t, rec.Header().Get("Content-Type"), "application/problem+json")
			actual, ok := f.ue.SmContextFindByPDUSessionID(1)
			require.True(t, ok)
			require.Same(t, sm, actual)
			require.Empty(t, f.requests())
			require.False(t, f.ue.IsClosing())
		})
	}
	f := newIssue1321Fixture(t)
	require.Equal(
		t,
		204,
		f.notify(t, models.AccessType_3_GPP_ACCESS, models.Udm_UECM_DeregistrationReason_SUBSCRIPTION_WITHDRAWN),
	)
	require.Len(t, f.requests(), 2, "legacy last-access SDM and policy cleanup")
}

func TestDeregistrationOtherTransientPreserved(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, state := range []string{"Authentication", "SecurityMode", "ContextSetup", "DeregistrationInitiated"} {
			t.Run(string(target)+state, func(t *testing.T) {
				f := newIssue1321Fixture(t)
				other := issue1321Other(target)
				f.ue.State[target].Set(ctx.Registered)
				switch state {
				case "Authentication":
					f.ue.State[other].Set(ctx.Authentication)
				case "SecurityMode":
					f.ue.State[other].Set(ctx.SecurityMode)
				case "ContextSetup":
					f.ue.State[other].Set(ctx.ContextSetup)
				case "DeregistrationInitiated":
					f.ue.State[other].Set(ctx.DeregistrationInitiated)
				}
				f.ue.SetOnGoing(other, &ctx.OnGoing{Procedure: ctx.OnGoingProcedureRegistration})
				f.ue.SetRegistrationRequestForAccess(other, nil)
				require.Equal(t, 204, f.notify(t, target, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION))
				require.Equal(t, state, string(f.ue.State[other].Current()))
				require.Equal(t, ctx.OnGoingProcedureRegistration, f.ue.OnGoing(other).Procedure)
				require.Empty(t, f.requests())
				require.False(t, f.ue.IsClosing())
			})
		}
	}
}

func TestDeregistrationTimerPreflightBeforeMutation(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, mode := range []string{"both", "otherOverTarget", "unknown"} {
			t.Run(string(target)+mode, func(t *testing.T) {
				f := newIssue1321Fixture(t)
				other := issue1321Other(target)
				f.ue.State[target].Set(ctx.Registered)
				f.ue.State[other].Set(ctx.Registered)
				sm := f.session(1, target)
				scope := ctx.TimerScope{RequiredAccess: target, AffectedAccess: ctx.AccessBoth}
				if mode == "otherOverTarget" {
					scope.AffectedAccess = ctx.AccessMaskFor(other)
				}
				if mode == "unknown" {
					scope = ctx.TimerScope{}
				}
				f.ue.StartT3522(
					factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 3},
					func(int32) {},
					func() {},
					scope,
				)
				timer := f.ue.T3522
				rec := callbackRequest(f, fmt.Sprintf(`{"accessType":%q,"deregReason":"UE_INITIAL_REGISTRATION"}`, target))
				require.Equal(t, 500, rec.Code)
				if mode == "unknown" {
					require.Contains(t, rec.Body.String(), "unknown timer owner")
				} else {
					require.Contains(t, rec.Body.String(), "mixed T3522 scope")
				}
				require.Same(t, timer, f.ue.T3522)
				require.True(t, f.ue.State[target].Is(ctx.Registered))
				require.True(t, f.ue.AccessAdmitted(target))
				actual, ok := f.ue.SmContextFindByPDUSessionID(1)
				require.True(t, ok)
				require.Same(t, sm, actual)
				require.Empty(t, f.requests())
			})
		}
	}
}

func TestDeregistrationConcurrentClosureExactlyOnce(t *testing.T) {
	f := newIssue1321Fixture(t)
	a, b := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
	for i, access := range []models.AccessType{a, b} {
		f.ue.State[access].Set(ctx.Registered)
		f.session(int32(i+1), access)
	}
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.releaseHook = func() { once.Do(func() { close(entered); <-proceed }) }
	done := make(chan int, 2)
	go func() { done <- f.notify(t, a, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION) }()
	callbackAwait(t, entered)
	go func() { done <- f.notify(t, b, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION) }()
	close(proceed)
	require.Equal(t, 204, callbackAwait(t, done))
	require.Equal(t, 204, callbackAwait(t, done))
	counts := map[string]int{}
	for _, call := range f.requests() {
		counts[call]++
	}
	require.Len(t, counts, 4)
	for _, count := range counts {
		require.Equal(t, 1, count)
	}
	_, ok := ctx.GetSelf().AmfUeFindBySupi(f.ue.Supi)
	require.False(t, ok)
}

func TestDeregistrationDuplicateHTTPJoinsOutcome(t *testing.T) {
	for _, status := range []int{204, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			f := newIssue1321Fixture(t)
			a := models.AccessType_3_GPP_ACCESS
			f.ue.State[a].Set(ctx.Registered)
			f.ue.State[issue1321Other(a)].Set(ctx.Registered)
			f.session(1, a)
			f.releaseStatus = status
			entered, proceed := make(chan struct{}), make(chan struct{})
			f.releaseHook = func() { close(entered); <-proceed }
			done := make(chan int, 2)
			go func() { done <- f.notify(t, a, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION) }()
			callbackAwait(t, entered)
			go func() { done <- f.notify(t, a, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION) }()
			close(proceed)
			require.Equal(t, status, callbackAwait(t, done))
			require.Equal(t, status, callbackAwait(t, done))
			require.Len(t, f.requests(), 1)
			require.Equal(t, status, f.notify(t, a, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION))
			require.Len(t, f.requests(), 1)
		})
	}
}

func TestDeregistrationSharedPartialFailureStillRecordsEarlierFailure(t *testing.T) {
	for _, kind := range []string{"smf", "sdm", "policy"} {
		t.Run(kind, func(t *testing.T) {
			f := newIssue1321Fixture(t)
			a := models.AccessType_3_GPP_ACCESS
			f.ue.State[a].Set(ctx.Registered)
			f.session(1, a)
			var sharedCalls atomic.Int32
			remote := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sharedCalls.Add(1)
				if kind == "sdm" && strings.Contains(r.URL.Path, "sdm-subscriptions") ||
					kind == "policy" && strings.Contains(r.URL.Path, "policies") {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(500)
					if _, writeErr := w.Write([]byte(`{"status":500,"cause":"SYSTEM_FAILURE"}`)); writeErr != nil {
						t.Error(writeErr)
					}
					return
				}
				w.WriteHeader(204)
			}))
			remote.Config.Protocols = new(http.Protocols)
			remote.Config.Protocols.SetUnencryptedHTTP2(true)
			remote.Start()
			t.Cleanup(remote.Close)
			f.ue.NudmSDMUri = remote.URL
			f.ue.PcfUri = remote.URL
			if kind == "smf" {
				f.releaseStatus = 500
			}
			require.Equal(t, 500, f.notify(t, a, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION))
			require.EqualValues(t, 2, sharedCalls.Load())
			_, ok := ctx.GetSelf().AmfUeFindBySupi(f.ue.Supi)
			require.False(t, ok, "only validated closure owner may perform policy-approved local reclaim despite remote failure")
			if kind == "sdm" {
				require.Equal(t, "issue1321-sdm", f.ue.SdmSubscriptionId)
			}
			if kind == "policy" {
				require.Equal(t, "issue1321-policy", f.ue.PolicyAssociationId)
			}
		})
	}
}

func TestDeregistrationStoppedPendingAllowsClosure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			f := newIssue1321Fixture(t)
			a := models.AccessType_3_GPP_ACCESS
			f.ue.State[a].Set(ctx.Registered)
			entered, proceed := make(chan struct{}), make(chan struct{})
			var notification models.Amf_Comm_N1N2MsgTxfrFailureNotification
			notice := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.NoError(t, json.NewDecoder(r.Body).Decode(&notification))
				close(entered)
				<-proceed
				if fail {
					w.WriteHeader(500)
				} else {
					w.WriteHeader(204)
				}
			}))
			notice.Config.Protocols = new(http.Protocols)
			notice.Config.Protocols.SetUnencryptedHTTP2(true)
			notice.Start()
			t.Cleanup(notice.Close)
			pending := &ctx.N1N2Message{
				Request: models.N1N2MessageTransferRequestBody{
					JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{N1n2FailureTxfNotifURI: notice.URL},
				},
				Status:      models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE,
				ResourceUri: "old-attempt",
			}
			f.ue.SetPendingN1N2Message(pending)
			f.ue.SetOnGoing(a, &ctx.OnGoing{Procedure: ctx.OnGoingProcedurePaging})
			f.ue.StartT3513(
				factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 3},
				func(int32) {},
				func() {},
				ctx.TimerScope{RequiredAccess: a, AffectedAccess: ctx.Access3GPP, Pending: pending},
			)
			done := make(chan int, 1)
			go func() { done <- f.notify(t, a, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION) }()
			callbackAwait(t, entered)
			f.ue.RegistrationMu.Lock()
			require.Nil(t, f.ue.PendingN1N2Message())
			require.Equal(t, ctx.OnGoingProcedureNothing, f.ue.OnGoing(a).Procedure)
			f.ue.RegistrationMu.Unlock()
			close(proceed)
			expected := 204
			if fail {
				expected = 500
			}
			require.Equal(t, expected, callbackAwait(t, done))
			require.Equal(t, "old-attempt", notification.N1n2MsgDataUri)
			require.Equal(t, models.Amf_Comm_N1N2MessageTransferCause_FAILURE_CAUSE_UNSPECIFIED, notification.Cause)
			_, ok := ctx.GetSelf().AmfUeFindBySupi(f.ue.Supi)
			require.False(t, ok)
		})
	}
}

func TestDeregistrationOAuthSnapshotChangedWithoutRetry(t *testing.T) {
	f := newIssue1321Fixture(t)
	a := models.AccessType_3_GPP_ACCESS
	other := issue1321Other(a)
	f.ue.State[a].Set(ctx.Registered)
	f.ue.State[other].Set(ctx.Registered)
	sm := f.session(1, a)
	sm.SetSmfID(uuid.NewString())
	self := ctx.GetSelf()
	oldNRF, oldID := self.NrfUri, self.NfId
	self.NfId = uuid.NewString()
	t.Cleanup(func() { self.NrfUri = oldNRF; self.NfId = oldID })
	entered, proceed := make(chan struct{}), make(chan struct{})
	var tokens atomic.Int32
	nrf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokens.Add(1)
		close(entered)
		<-proceed
		w.Header().Set("Content-Type", "application/json")
		if _,
			writeErr := w.Write([]byte(`{"access_token":"token","token_type":"Bearer","expires_in":3600}`)); writeErr != nil {
			t.Error(writeErr)
		}
	}))
	nrf.Config.Protocols = new(http.Protocols)
	nrf.Config.Protocols.SetUnencryptedHTTP2(true)
	nrf.Start()
	t.Cleanup(nrf.Close)
	self.NrfUri = nrf.URL
	self.OAuth2Required.Store(true)
	done := make(chan int, 1)
	go func() { done <- f.notify(t, a, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION) }()
	callbackAwait(t, entered)
	f.ue.RegistrationMu.Lock()
	replacement := ctx.NewSmContext(1)
	replacement.SetAccessType(a)
	replacement.SetSmfID(uuid.NewString())
	replacement.SetSmfUri(f.nf.URL)
	replacement.SetSmContextRef("replacement")
	f.ue.StoreSmContext(1, replacement)
	f.ue.RegistrationMu.Unlock()
	close(proceed)
	require.Equal(t, 500, callbackAwait(t, done))
	require.EqualValues(t, 1, tokens.Load())
	require.Empty(t, f.requests())
	require.True(t, f.ue.State[a].Is(ctx.Registered))
	require.True(t, f.ue.AccessAdmitted(a))
	actual, ok := f.ue.SmContextFindByPDUSessionID(1)
	require.True(t, ok)
	require.Same(t, replacement, actual)
}

func TestDeregistrationClosureOwnerCannotBeBorrowed(t *testing.T) {
	f := newIssue1321Fixture(t)
	a, b := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
	f.ue.State[a].Set(ctx.Registered)
	f.ue.State[b].Set(ctx.Registered)
	f.ue.RegistrationMu.Lock()
	first, err := gmm.RetireAccessLocked(f.ue, a)
	require.NoError(t, err)
	last, err := gmm.RetireAccessLocked(f.ue, b)
	require.NoError(t, err)
	require.NoError(t, f.ue.TryCloseRetiredUE(&last))
	_, err = f.ue.CaptureSharedCleanupLocked(&first)
	require.Error(t, err)
	copiedSnapshot := last
	_, err = f.ue.CaptureSharedCleanupLocked(&copiedSnapshot)
	require.Error(t, err)
	_, err = f.ue.CaptureSharedCleanupLocked(&last)
	require.NoError(t, err)
	f.ue.RegistrationMu.Unlock()
}

func TestDeregistrationStoppedCrossAccessKeepsReplacement(t *testing.T) {
	f := newIssue1321Fixture(t)
	target, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
	f.ue.State[target].Set(ctx.Registered)
	f.ue.State[other].Set(ctx.Registered)
	otherSM := f.session(2, other)
	entered, respond := make(chan struct{}), make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(respond) }) }
	defer release()
	notice := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-respond; w.WriteHeader(204) }),
	)
	notice.Config.Protocols = new(http.Protocols)
	notice.Config.Protocols.SetUnencryptedHTTP2(true)
	notice.Start()
	t.Cleanup(notice.Close)
	pending := &ctx.N1N2Message{
		Request: models.N1N2MessageTransferRequestBody{
			JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{N1n2FailureTxfNotifURI: notice.URL},
		},
		Status:      models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE,
		ResourceUri: "old-cross-access",
	}
	f.ue.SetPendingN1N2Message(pending)
	f.ue.SetOnGoing(other, &ctx.OnGoing{Procedure: ctx.OnGoingProcedurePaging})
	f.ue.StartT3513(
		factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4},
		func(int32) {},
		func() {},
		ctx.TimerScope{RequiredAccess: target, AffectedAccess: ctx.AccessNon3GPP, Pending: pending},
	)
	done := make(chan int, 1)
	go func() { done <- f.notify(t, target, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION) }()
	callbackAwait(t, entered)
	f.ue.RegistrationMu.Lock()
	f.ue.Lock.Lock()
	require.Nil(t, f.ue.PendingN1N2Message())
	require.Equal(t, ctx.OnGoingProcedureNothing, f.ue.OnGoing(other).Procedure)
	replacement := &ctx.N1N2Message{ResourceUri: "replacement"}
	require.True(t, f.ue.TrySetPendingN1N2Message(replacement, other, ctx.AccessNon3GPP))
	f.ue.SetOnGoing(other, &ctx.OnGoing{Procedure: ctx.OnGoingProcedureRegistration})
	f.ue.Lock.Unlock()
	f.ue.RegistrationMu.Unlock()
	release()
	require.Equal(t, 204, callbackAwait(t, done))
	require.Same(t, replacement, f.ue.PendingN1N2Message())
	require.Equal(t, ctx.OnGoingProcedureRegistration, f.ue.OnGoing(other).Procedure)
	require.True(t, f.ue.State[other].Is(ctx.Registered))
	actual, ok := f.ue.SmContextFindByPDUSessionID(2)
	require.True(t, ok)
	require.Same(t, otherSM, actual)
	require.Empty(t, f.requests())
}

func TestDeregistrationUnexpectedReplacementBlocksClosure(t *testing.T) {
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(access), func(t *testing.T) {
			f := newIssue1321Fixture(t)
			f.ue.State[access].Set(ctx.Registered)
			f.session(1, access)
			entered, respond := make(chan struct{}), make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(respond) }) }
			defer release()
			f.releaseHook = func() { close(entered); <-respond }
			done := make(chan int, 1)
			go func() { done <- f.notify(t, access, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION) }()
			callbackAwait(t, entered)
			replacement := ctx.NewSmContext(1)
			replacement.SetAccessType(access)
			replacement.SetSmContextRef("unexpected")
			// Deliberate fault injection bypasses admission, emulating a legacy rogue writer.
			// Production TryStore rejects this target; CAS must still never delete it.
			f.ue.SmContextList.Store(int32(1), replacement)
			release()
			require.Equal(t, 500, callbackAwait(t, done))
			require.False(t, f.ue.IsClosing())
			actual, ok := f.ue.SmContextFindByPDUSessionID(1)
			require.True(t, ok)
			require.Same(t, replacement, actual)
			require.Len(t, f.requests(), 1)
			require.Equal(t, "issue1321-sdm", f.ue.SdmSubscriptionId)
			require.Equal(t, "issue1321-policy", f.ue.PolicyAssociationId)
			pooled, ok := ctx.GetSelf().AmfUeFindBySupi(f.ue.Supi)
			require.True(t, ok)
			require.Same(t, f.ue, pooled)
		})
	}
}

type callbackBlockedConn struct {
	ngaptesting.SctpConnStub
	entered, resume chan struct{}
}

func (c *callbackBlockedConn) Write(packet []byte) (int, error) {
	close(c.entered)
	<-c.resume
	return len(packet), nil
}

func TestDeregistrationPostNGAPRevalidatesReopenedAccess(t *testing.T) {
	f := newIssue1321Fixture(t)
	access := models.AccessType_3_GPP_ACCESS
	f.ue.State[access].Set(ctx.Registered)
	entered, respond := make(chan struct{}), make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(respond) }) }
	defer release()
	conn := &callbackBlockedConn{entered: entered, resume: respond}
	ran := ctx.GetSelf().NewAmfRan(conn)
	ran.AnType = access
	t.Cleanup(func() { ctx.GetSelf().AmfRanPool.Delete(conn) })
	old, err := ran.NewRanUe(1)
	require.NoError(t, err)
	t.Cleanup(func() {
		if removeErr := old.Remove(); removeErr != nil {
			t.Error(removeErr)
		}
	})
	common.AttachRanUeToAmfUeAndReleaseOldIfAny(f.ue, old)
	done := make(chan int, 1)
	go func() { done <- f.notify(t, access, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION) }()
	callbackAwait(t, entered)
	// This test exercises the admission primitive boundary. Real NAS security /
	// authenticated reopen are separately required by preserved 4D/4F tests.
	f.ue.RegistrationMu.Lock()
	require.NoError(t, f.ue.ReopenAccessTimersLocked(access))
	f.ue.State[access].Set(ctx.Registered)
	replacement, err := ran.NewRanUe(2)
	require.NoError(t, err)
	t.Cleanup(func() {
		if removeErr := replacement.Remove(); removeErr != nil {
			t.Error(removeErr)
		}
	})
	common.AttachRanUeToAmfUeAndReleaseOldIfAnyLocked(f.ue, replacement)
	f.ue.RegistrationMu.Unlock()
	release()
	require.Equal(t, 500, callbackAwait(t, done))
	require.Same(t, replacement, f.ue.GetRanUe(access))
	require.True(t, f.ue.State[access].Is(ctx.Registered))
	require.False(t, f.ue.IsClosing())
	require.Empty(t, f.requests())
}

func TestDeregistrationMultipleSMFailuresAreNotOverwritten(t *testing.T) {
	f := newIssue1321Fixture(t)
	access := models.AccessType_3_GPP_ACCESS
	f.ue.State[access].Set(ctx.Registered)
	var attempts atomic.Int32
	remote := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		if strings.Contains(r.URL.Path, "/1/") {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(500)
			if _, writeErr := w.Write([]byte(`{"status":500,"cause":"SYSTEM_FAILURE"}`)); writeErr != nil {
				t.Error(writeErr)
			}
			return
		}
		w.WriteHeader(204)
	}))
	remote.Config.Protocols = new(http.Protocols)
	remote.Config.Protocols.SetUnencryptedHTTP2(true)
	remote.Start()
	t.Cleanup(remote.Close)
	for _, id := range []int32{1, 2} {
		sm := f.session(id, access)
		sm.SetSmfUri(remote.URL)
	}
	require.Equal(t, 500, f.notify(t, access, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION))
	require.EqualValues(t, 2, attempts.Load())
	require.Len(t, f.requests(), 2, "last access shared cleanup still follows validated closure")
	_, ok := ctx.GetSelf().AmfUeFindBySupi(f.ue.Supi)
	require.False(t, ok)
}

func TestDeregistrationSharedOAuthFailureReclaimsValidatedClosedUE(t *testing.T) {
	f := newIssue1321Fixture(t)
	access := models.AccessType_3_GPP_ACCESS
	f.ue.State[access].Set(ctx.Registered)
	self := ctx.GetSelf()
	oldNRF, oldID := self.NrfUri, self.NfId
	t.Cleanup(func() { self.NrfUri = oldNRF; self.NfId = oldID })
	self.NfId = uuid.NewString()
	f.ue.UdmId = uuid.NewString()
	f.ue.PcfId = uuid.NewString()
	var tokens atomic.Int32
	nrf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokens.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(500)
		if _, writeErr := w.Write([]byte(`{"error":"server_error"}`)); writeErr != nil {
			t.Error(writeErr)
		}
	}))
	nrf.Config.Protocols = new(http.Protocols)
	nrf.Config.Protocols.SetUnencryptedHTTP2(true)
	nrf.Start()
	t.Cleanup(nrf.Close)
	self.NrfUri = nrf.URL
	self.OAuth2Required.Store(true)
	require.Equal(t, 500, f.notify(t, access, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION))
	require.True(t, f.ue.IsClosing())
	require.True(t, f.ue.State[access].Is(ctx.Deregistered))
	require.Empty(t, f.requests())
	_, ok := self.AmfUeFindBySupi(f.ue.Supi)
	require.False(t, ok, "validated closed UE must not permanently block registration")
	require.Equal(t, "issue1321-sdm", f.ue.SdmSubscriptionId)
	require.Equal(t, "issue1321-policy", f.ue.PolicyAssociationId)
	require.Equal(t, 404, f.notify(t, access, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION))
	// An in-flight duplicate already holding the old pointer observes its exact
	// cached failure; it cannot run cleanup against a later pooled UE.
	newer := self.NewAmfUe(f.ue.Supi)
	t.Cleanup(newer.Remove)
	problem, err := f.server.DeregistrationNotificationProcedure(f.ue, models.Udm_UECM_DeregistrationData{
		AccessType: access, DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
	})
	require.NoError(t, err)
	require.EqualValues(t, 500, problem.Status)
	pooled, exists := self.AmfUeFindBySupi(newer.Supi)
	require.True(t, exists)
	require.Same(t, newer, pooled)
	require.True(t, newer.AccessAdmitted(access))
	require.EqualValues(t, 1, tokens.Load(), "bounded attempt, no implicit retry or token loop")
}

func TestDeregistrationNFCallbacksDuringFullHTTPRelease(t *testing.T) {
	for _, kind := range []string{"SMStatus", "N1N2"} {
		t.Run(kind, func(t *testing.T) {
			f := newIssue1321Fixture(t)
			a := models.AccessType_3_GPP_ACCESS
			other := issue1321Other(a)
			f.ue.State[a].Set(ctx.Registered)
			f.ue.State[other].Set(ctx.Registered)
			f.session(1, a)
			f.session(3, a)
			otherSM := f.session(2, other)
			router := gin.New()
			router.POST(
				factory.AmfCallbackResUriPrefix+"/smContextStatus/:supi/:pduSessionId",
				f.server.HTTPSmContextStatusNotify,
			)
			router.POST("/namf-comm/v1/ue-contexts/:ueContextId/n1-n2-messages", f.server.HTTPN1N2MessageTransfer)
			server := httptest.NewServer(router)
			t.Cleanup(server.Close)
			result := make(chan error, 1)
			var once sync.Once
			f.releaseHook = func() {
				once.Do(func() {
					path := factory.AmfCallbackResUriPrefix + "/smContextStatus/" + f.ue.Supi + "/3"
					body := `{"statusInfo":{"resourceStatus":"RELEASED"}}`
					content := "application/json"
					expected := 204
					if kind == "N1N2" {
						path = "/namf-comm/v1/ue-contexts/" + f.ue.Supi + "/n1-n2-messages"
						body = `{"pduSessionId":999,"n1MessageContainer":{"n1MessageClass":"SM","n1MessageContent":{"contentId":"n1"}}}`
						body = "--issue1321\r\nContent-Type: application/json\r\n\r\n" + body + "\r\n--issue1321\r\n" +
							"Content-Type: application/vnd.3gpp.5gnas" +
							"\r\nContent-ID: n1\r\n\r\n" + string(
							[]byte{0x2e, 1, 0, 0xc3, 0x1c},
						) + "\r\n--issue1321--\r\n"
						content = "multipart/related; boundary=issue1321"
						expected = 404
					}
					client := &http.Client{Timeout: 3 * time.Second}
					request, requestErr := http.NewRequestWithContext(
						t.Context(),
						http.MethodPost,
						server.URL+path,
						strings.NewReader(body),
					)
					require.NoError(t, requestErr)
					request.Header.Set("Content-Type", content)
					response, err := client.Do(request)
					if err == nil {
						func() {
							if closeErr := response.Body.Close(); closeErr != nil {
								t.Error(closeErr)
							}
						}()
						if response.StatusCode != expected {
							err = fmt.Errorf("callback status=%d", response.StatusCode)
						}
					}
					result <- err
				})
			}
			require.Equal(t, 204, f.notify(t, a, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION))
			require.NoError(t, callbackAwait(t, result))
			actual, ok := f.ue.SmContextFindByPDUSessionID(2)
			require.True(t, ok)
			require.Same(t, otherSM, actual)
		})
	}
}

// Preserve baseline local/shared cleanup for every recognized non-Initial reason,
// without silently inventing SMF Release or reason-specific NAS signaling.
func TestDeregistrationNonInitialSingleAccessCompatibility(t *testing.T) {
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
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, reason := range reasons {
			for _, connected := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/connected=%t", access, reason, connected), func(t *testing.T) {
					f := newIssue1321Fixture(t)
					f.ue.State[access].Set(ctx.Registered)
					f.session(1, access)
					if connected {
						f.connect(t, access)
					}
					require.Equal(t, 204, f.notify(t, access, reason))
					require.True(t, f.ue.State[access].Is(ctx.Deregistered))
					require.Nil(t, f.ue.GetRanUe(access))
					_, present := f.ue.SmContextFindByPDUSessionID(1)
					require.False(t, present)
					_, pooled := ctx.GetSelf().AmfUeFindBySupi(f.ue.Supi)
					require.False(t, pooled)
					require.ElementsMatch(t, []string{
						"DELETE /nudm-sdm/v2/" + f.ue.Supi + "/sdm-subscriptions/issue1321-sdm",
						"DELETE /npcf-am-policy-control/v1/policies/issue1321-policy",
					}, f.requests(), "no SMF Release for non-Initial reasons")
				})
			}
		}
	}
}

func TestDeregistrationSharedOAuthFailureRevalidatesBeforeReclaim(t *testing.T) {
	f := newIssue1321Fixture(t)
	access := models.AccessType_3_GPP_ACCESS
	f.ue.State[access].Set(ctx.Registered)
	self := ctx.GetSelf()
	oldNRF, oldID := self.NrfUri, self.NfId
	t.Cleanup(func() { self.NrfUri = oldNRF; self.NfId = oldID })
	self.NfId = uuid.NewString()
	f.ue.UdmId = uuid.NewString()
	entered, resume := make(chan struct{}), make(chan struct{})
	nrf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-resume
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(500)
	}))
	nrf.Config.Protocols = new(http.Protocols)
	nrf.Config.Protocols.SetUnencryptedHTTP2(true)
	nrf.Start()
	t.Cleanup(nrf.Close)
	self.NrfUri = nrf.URL
	self.OAuth2Required.Store(true)
	done := make(chan int, 1)
	go func() { done <- f.notify(t, access, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION) }()
	callbackAwait(t, entered)
	// Deliberate legacy-writer fault injection: a changed reference invalidates
	// the reclaim snapshot even though closing and LocalComplete remain true.
	f.ue.Lock.Lock()
	f.ue.SdmSubscriptionId = "replacement-subscription"
	f.ue.Lock.Unlock()
	close(resume)
	require.Equal(t, 500, callbackAwait(t, done))
	pooled, exists := self.AmfUeFindBySupi(f.ue.Supi)
	require.True(t, exists)
	require.Same(t, f.ue, pooled)
	require.Equal(t, "replacement-subscription", f.ue.SdmSubscriptionId)
	require.Empty(t, f.requests())
}

// Flip token readiness only AFTER PrepareSharedCleanup has returned. A valid
// closed UE must not become permanently pooled when Execute rejects that token.
type sharedReadinessHook struct{ changed bool }

func (*sharedReadinessHook) Levels() []logrus.Level { return []logrus.Level{logrus.InfoLevel} }
func (h *sharedReadinessHook) Fire(entry *logrus.Entry) error {
	if entry.Message == "UDM retirement cleanup outcome" &&
		entry.Data["kind"] == consumer.CleanupSDM && entry.Data["stage"] == "prepared" {
		ctx.GetSelf().OAuth2Required.Store(true)
		h.changed = true
	}
	return nil
}

func TestDeregistrationSharedReadinessFailureReclaimsValidatedClosedUE(t *testing.T) {
	f := newIssue1321Fixture(t)
	access := models.AccessType_3_GPP_ACCESS
	f.ue.State[access].Set(ctx.Registered)
	hook := &sharedReadinessHook{}
	log := logger.CallbackLog.Logger
	previous := log.ReplaceHooks(logrus.LevelHooks{})
	hooks := logrus.LevelHooks{}
	for level, installed := range previous {
		hooks[level] = append([]logrus.Hook(nil), installed...)
	}
	hooks.Add(hook)
	log.ReplaceHooks(hooks)
	t.Cleanup(func() { log.ReplaceHooks(previous) })
	require.Equal(t, 500, f.notify(t, access, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION))
	require.True(t, hook.changed)
	require.Empty(t, f.requests(), "no request may use invalidated OAuth preparation")
	_, exists := ctx.GetSelf().AmfUeFindBySupi(f.ue.Supi)
	require.False(t, exists)
	require.Equal(t, "issue1321-sdm", f.ue.SdmSubscriptionId)
	require.Equal(t, "issue1321-policy", f.ue.PolicyAssociationId)
}
