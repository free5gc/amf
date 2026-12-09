package processor

import (
	stdctx "context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

type (
	cleanupCall    struct{ Path, Authorization string }
	cleanupFixture struct {
		ue       *amf_context.AmfUe
		c        *consumer.Consumer
		nf       *httptest.Server
		mu       sync.Mutex
		calls    []cleanupCall
		statuses map[string]int
		hook     func(http.ResponseWriter, *http.Request) bool
	}
)

func newCleanupFixture(t *testing.T) *cleanupFixture {
	t.Helper()
	self := amf_context.GetSelf()
	guamis,
		nrf,
		nfid,
		oauth,
		cfg := self.ServedGuamiList,
		self.NrfUri,
		self.NfId,
		self.OAuth2Required.Load(),
		factory.AmfConfig
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	self.NfId = uuid.NewString()
	self.OAuth2Required.Store(false)
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() {
		self.ServedGuamiList = guamis
		self.NrfUri = nrf
		self.NfId = nfid
		self.OAuth2Required.Store(oauth)
		factory.AmfConfig = cfg
	})
	f := &cleanupFixture{statuses: map[string]int{}}
	f.nf = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls = append(f.calls, cleanupCall{r.URL.Path, r.Header.Get("Authorization")})
		status := http.StatusNoContent
		for key, value := range f.statuses {
			if strings.Contains(r.URL.Path, key) {
				status = value
			}
		}
		hook := f.hook
		f.mu.Unlock()
		if hook != nil && hook(w, r) {
			return
		}
		if status >= 400 {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(status)
			if _, writeErr := fmt.Fprintf(w, `{"status":%d,"cause":"SYSTEM_FAILURE"}`, status); writeErr != nil {
				t.Error(writeErr)
			}
			return
		}
		w.WriteHeader(status)
	}))
	f.nf.Config.Protocols = new(http.Protocols)
	f.nf.Config.Protocols.SetUnencryptedHTTP2(true)
	f.nf.Start()
	t.Cleanup(f.nf.Close)
	var err error
	f.c, err = consumer.NewConsumer(nil)
	require.NoError(t, err)
	f.ue = self.NewAmfUe("imsi-208930000004100")
	f.ue.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Registered)
	f.ue.UdmId = uuid.NewString()
	f.ue.NudmSDMUri = f.nf.URL
	f.ue.SdmSubscriptionId = "sdm-1"
	f.ue.PcfId = uuid.NewString()
	f.ue.PcfUri = f.nf.URL
	f.ue.PolicyAssociationId = "policy-1"
	f.ue.AmPolicyAssociation = &models.Pcf_AMPolCtrl_PolicyAssociation{}
	t.Cleanup(f.ue.Remove)
	return f
}

func (f *cleanupFixture) session(id int32, access models.AccessType) *amf_context.SmContext {
	sm := amf_context.NewSmContext(id)
	sm.SetAccessType(access)
	sm.SetSmfID(uuid.NewString())
	sm.SetSmfUri(f.nf.URL)
	sm.SetSmContextRef(fmt.Sprintf("sm-%d", id))
	f.ue.StoreSmContext(id, sm)
	return sm
}

func (f *cleanupFixture) prepare(t *testing.T) *AccessCleanupPlan {
	t.Helper()
	p, _, err := PrepareAccessCleanup(
		stdctx.Background(),
		f.c,
		f.ue,
		models.AccessType_3_GPP_ACCESS,
		consumer.CleanupLimits{},
	)
	require.NoError(t, err)
	return p
}

func (f *cleanupFixture) retire(t *testing.T, p *AccessCleanupPlan) *amf_context.AccessRetirementSnapshot {
	t.Helper()
	f.ue.RegistrationMu.Lock()
	defer f.ue.RegistrationMu.Unlock()
	require.NoError(t, p.ValidateForRetirementLocked(f.ue))
	snapshot, err := gmm.RetireAccessLocked(f.ue, models.AccessType_3_GPP_ACCESS)
	require.NoError(t, err)
	require.True(t, snapshot.LocalComplete)
	return &snapshot
}

func (f *cleanupFixture) release(
	t *testing.T,
	p *AccessCleanupPlan,
	s *amf_context.AccessRetirementSnapshot,
) RetirementCleanupOutcome {
	t.Helper()
	f.ue.RegistrationMu.Lock()
	defer f.ue.RegistrationMu.Unlock()
	return p.ReleaseRetiredAccessLocked(stdctx.Background(), f.c, f.ue, s)
}

func cleanupNRF(t *testing.T, f *cleanupFixture, hook func(http.ResponseWriter, *http.Request) bool) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if hook != nil && hook(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _,
			writeErr := fmt.Fprintf(w,
			`{"access_token":%q,"token_type":"Bearer","expires_in":3600}`,
			"token-"+r.Form.Get("targetNfInstanceId")); writeErr != nil {
			t.Error(writeErr)
		}
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	t.Cleanup(server.Close)
	amf_context.GetSelf().NrfUri = server.URL
	amf_context.GetSelf().OAuth2Required.Store(true)
	return server
}

type prepareResult struct {
	plan *AccessCleanupPlan
	out  RetirementCleanupOutcome
	err  error
}

func TestOAuthPreparationDoesNotHoldUEGate(t *testing.T) {
	f := newCleanupFixture(t)
	sm := f.session(1, models.AccessType_3_GPP_ACCESS)
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(proceed) }) }
	defer unblock()
	nrf := cleanupNRF(t, f, func(_ http.ResponseWriter, _ *http.Request) bool { close(entered); <-proceed; return false })
	t.Cleanup(unblock)
	_ = nrf
	done := make(chan prepareResult, 1)
	go func() {
		p, o, e := PrepareAccessCleanup(
			stdctx.Background(),
			f.c,
			f.ue,
			models.AccessType_3_GPP_ACCESS,
			consumer.CleanupLimits{},
		)
		done <- prepareResult{p, o, e}
	}()
	waitAdmissionChannel(t, entered, "OAuth request did not reach barrier")
	acquired := make(chan struct{})
	go func() {
		f.ue.RegistrationMu.Lock()
		f.ue.Lock.Lock()
		f.ue.RanUeMu.Lock()
		f.ue.TimerScopeSnapshot(&f.ue.T3550)
		f.ue.RanUeMu.Unlock()
		f.ue.Lock.Unlock()
		f.ue.RegistrationMu.Unlock()
		close(acquired)
	}()
	waitAdmissionChannel(t, acquired, "OAuth held UE gate/inner locks")
	unblock()
	result := <-done
	require.NoError(t, result.err)
	retired := f.retire(t, result.plan)
	out := f.release(t, result.plan, retired)
	require.Len(t, out.Items, 1)
	require.True(t, out.Items[0].Remote.Accepted)
	require.True(t, out.Items[0].LocalDeleted)
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Len(t, f.calls, 1)
	require.Equal(t, "Bearer token-"+sm.SmfID(), f.calls[0].Authorization)
}

func TestOAuthSnapshotReplacementAndNFIdentityChange(t *testing.T) {
	for _, kind := range []string{"pointer", "NF identity", "reference", "new target session"} {
		t.Run(kind, func(t *testing.T) {
			f := newCleanupFixture(t)
			sm := f.session(1, models.AccessType_3_GPP_ACCESS)
			entered, proceed := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(proceed) }) }
			defer unblock()
			cleanupNRF(t, f, func(_ http.ResponseWriter, _ *http.Request) bool { close(entered); <-proceed; return false })
			t.Cleanup(unblock)
			done := make(chan prepareResult, 1)
			go func() {
				p, o, e := PrepareAccessCleanup(
					stdctx.Background(),
					f.c,
					f.ue,
					models.AccessType_3_GPP_ACCESS,
					consumer.CleanupLimits{},
				)
				done <- prepareResult{p, o, e}
			}()
			waitAdmissionChannel(t, entered, "OAuth barrier missing")
			f.ue.RegistrationMu.Lock()
			switch kind {
			case "pointer":
				f.session(1, models.AccessType_3_GPP_ACCESS)
			case "NF identity":
				sm.SetSmfID(uuid.NewString())
			case "reference":
				sm.SetSmContextRef("new-reference")
			case "new target session":
				f.session(2, models.AccessType_3_GPP_ACCESS)
			}
			f.ue.RegistrationMu.Unlock()
			unblock()
			r := <-done
			require.Error(t, r.err)
			require.Nil(t, r.plan)
			require.True(t, f.ue.State[models.AccessType_3_GPP_ACCESS].Is(amf_context.Registered))
			require.True(t, f.ue.AccessAdmitted(models.AccessType_3_GPP_ACCESS))
			f.mu.Lock()
			defer f.mu.Unlock()
			require.Empty(t, f.calls)
		})
	}
}

func TestOAuthPreparationFailureBeforeMutation(t *testing.T) {
	for _, kind := range []string{"HTTP failure", "deadline", "caller canceled"} {
		t.Run(kind, func(t *testing.T) {
			f := newCleanupFixture(t)
			sm := f.session(1, models.AccessType_3_GPP_ACCESS)
			cleanupNRF(t, f, func(w http.ResponseWriter, r *http.Request) bool {
				if kind == "HTTP failure" {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(500)
					if _, writeErr := fmt.Fprint(w, `{"status":500,"cause":"SYSTEM_FAILURE"}`); writeErr != nil {
						t.Error(writeErr)
					}
					return true
				}
				<-r.Context().Done()
				return true
			})
			parent, cancel := stdctx.WithCancel(stdctx.Background())
			defer cancel()
			if kind == "caller canceled" {
				cancel()
			}
			p, out, err := PrepareAccessCleanup(
				parent,
				f.c,
				f.ue,
				models.AccessType_3_GPP_ACCESS,
				consumer.CleanupLimits{Token: 100 * time.Millisecond},
			)
			require.Error(t, err)
			require.Nil(t, p)
			require.True(t, f.ue.State[models.AccessType_3_GPP_ACCESS].Is(amf_context.Registered))
			require.True(t, f.ue.AccessAdmitted(models.AccessType_3_GPP_ACCESS))
			current, ok := f.ue.SmContextFindByPDUSessionID(1)
			require.True(t, ok)
			require.Same(t, sm, current)
			require.True(t, out.HasFailures())
			f.mu.Lock()
			require.Empty(t, f.calls)
			f.mu.Unlock()
		})
	}
}

func TestContextAwareNFRequestDeadline(t *testing.T) {
	for _, kind := range []consumer.CleanupKind{consumer.CleanupSMF, consumer.CleanupSDM, consumer.CleanupPolicy} {
		t.Run(string(kind), func(t *testing.T) {
			f := newCleanupFixture(t)
			f.hook = func(_ http.ResponseWriter, r *http.Request) bool { <-r.Context().Done(); return true }
			p, prep := f.c.PrepareCleanupRequest(
				stdctx.Background(),
				consumer.CleanupRequest{
					Kind:      kind,
					Access:    models.AccessType_3_GPP_ACCESS,
					SessionID: 1,
					NFID:      uuid.NewString(),
					URI:       f.nf.URL,
					Reference: "deadline-ref",
					SUPI:      f.ue.Supi,
				},
				consumer.CleanupLimits{Request: 100 * time.Millisecond},
			)
			require.NoError(t, prep.Err)
			out := f.c.SendPreparedCleanupRequest(stdctx.Background(), p)
			require.Error(t, out.Err)
			require.Equal(t, "request-deadline", out.Stage)
			require.True(t, out.Attempted)
			require.False(t, out.Accepted)
		})
	}
}

func TestRemoteFailureAndLocalCASRecordedSeparately(t *testing.T) {
	f := newCleanupFixture(t)
	f.session(1, models.AccessType_3_GPP_ACCESS)
	other := f.session(2, models.AccessType_NON_3_GPP_ACCESS)
	f.ue.State[models.AccessType_NON_3_GPP_ACCESS].Set(amf_context.Registered)
	f.statuses["sm-1"] = 500
	p := f.prepare(t)
	s := f.retire(t, p)
	out := f.release(t, p, s)
	require.Len(t, out.Items, 1)
	item := out.Items[0]
	require.False(t, item.Remote.Accepted)
	require.Equal(t, 500, item.Remote.HTTPStatus)
	require.Error(t, item.Remote.Err)
	require.True(t, item.LocalDeleted)
	require.False(t, item.LocalCASMiss)
	require.True(t, out.HasFailures())
	current, ok := f.ue.SmContextFindByPDUSessionID(2)
	require.True(t, ok)
	require.Same(t, other, current)
	require.Equal(t, "sdm-1", f.ue.SdmSubscriptionId)
	require.Equal(t, "policy-1", f.ue.PolicyAssociationId)
	f.ue.RegistrationMu.Lock()
	err := f.ue.TryCloseRetiredUE(s)
	f.ue.RegistrationMu.Unlock()
	require.Error(t, err, "remote failure is not permission to Remove")
}

func TestMultipleSMReleaseFailureAggregation(t *testing.T) {
	f := newCleanupFixture(t)
	for _, id := range []int32{1, 2, 3} {
		f.session(id, models.AccessType_3_GPP_ACCESS)
	}
	f.statuses["sm-1"] = 500
	f.statuses["sm-2"] = 503
	p := f.prepare(t)
	s := f.retire(t, p)
	out := f.release(t, p, s)
	require.Len(t, out.Items, 3)
	require.Equal(t, 500, out.Items[0].Remote.HTTPStatus)
	require.Equal(t, 503, out.Items[1].Remote.HTTPStatus)
	require.Equal(t, 204, out.Items[2].Remote.HTTPStatus)
	for i, item := range out.Items {
		require.True(t, item.LocalDeleted)
		require.Equal(t, int32(i+1), item.Remote.Request.SessionID)
		require.NotEmpty(t, item.Remote.Request.NFID)
		require.Equal(t, fmt.Sprintf("sm-%d", i+1), item.Remote.Request.Reference)
	}
	require.Error(t, out.Items[0].Remote.Err)
	require.Error(t, out.Items[1].Remote.Err)
	require.NoError(t, out.Items[2].Remote.Err)
	require.True(t, out.HasFailures())
	require.True(t, out.MayCheckClosure(), "eligible to CHECK closure, not automatic Remove")
}

func TestSMReleaseResponseKeepsReplacement(t *testing.T) {
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(access), func(t *testing.T) {
			f := newCleanupFixture(t)
			f.session(1, models.AccessType_3_GPP_ACCESS)
			p := f.prepare(t)
			s := f.retire(t, p)
			entered, proceed := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(proceed) }) }
			defer unblock()
			t.Cleanup(unblock)
			f.hook = func(_ http.ResponseWriter, _ *http.Request) bool { close(entered); <-proceed; return false }
			done := make(chan RetirementCleanupOutcome, 1)
			go func() { done <- f.release(t, p, s) }()
			waitAdmissionChannel(t, entered, "release barrier missing")
			replacement := amf_context.NewSmContext(1)
			replacement.SetAccessType(access)
			replacement.SetSmfID(uuid.NewString())
			replacement.SetSmfUri(f.nf.URL)
			replacement.SetSmContextRef("replacement")
			if access == models.AccessType_3_GPP_ACCESS {
				// Deliberately bypass admission to test invariant-failure containment.
				f.ue.SmContextList.Store(int32(1), replacement)
			} else {
				require.True(t, f.ue.TryStoreSmContext(1, replacement))
			}
			unblock()
			out := <-done
			require.True(t, out.Items[0].Remote.Accepted)
			require.True(t, out.Items[0].LocalCASMiss)
			require.False(t, out.Items[0].LocalDeleted)
			now, ok := f.ue.SmContextFindByPDUSessionID(1)
			require.True(t, ok)
			require.Same(t, replacement, now)
			f.ue.RegistrationMu.Lock()
			err := f.ue.TryCloseRetiredUE(s)
			f.ue.RegistrationMu.Unlock()
			require.Error(t, err)
			if access == models.AccessType_3_GPP_ACCESS {
				require.True(t, out.UnexpectedTargetReplacement)
				require.False(t, out.MayCheckClosure())
			}
		})
	}
}

func TestUnexpectedTargetReplacementBlocksClosure(t *testing.T) {
	f := newCleanupFixture(t)
	f.session(1, models.AccessType_3_GPP_ACCESS)
	p := f.prepare(t)
	s := f.retire(t, p)
	replacement := amf_context.NewSmContext(99)
	replacement.SetAccessType(models.AccessType_3_GPP_ACCESS)
	f.ue.SmContextList.Store(int32(99), replacement)
	out := f.release(t, p, s)
	require.True(t, out.UnexpectedTargetReplacement)
	require.True(t, out.TargetRoutingRemaining)
	require.False(t, out.MayCheckClosure())
	f.ue.RegistrationMu.Lock()
	err := f.ue.TryCloseRetiredUE(s)
	f.ue.RegistrationMu.Unlock()
	require.Error(t, err)
}

func prepareClosedShared(t *testing.T, f *cleanupFixture) (*SharedCleanupPlan, *amf_context.AccessRetirementSnapshot) {
	p := f.prepare(t)
	s := f.retire(t, p)
	out := f.release(t, p, s)
	require.True(t, out.MayCheckClosure())
	// Calling shared cleanup before closure must never start token or NF HTTP.
	_, _, err := PrepareSharedCleanup(stdctx.Background(), f.c, f.ue, s, consumer.CleanupLimits{})
	require.Error(t, err)
	f.ue.RegistrationMu.Lock()
	require.NoError(t, f.ue.TryCloseRetiredUE(s))
	f.ue.RegistrationMu.Unlock()
	shared, _, err := PrepareSharedCleanup(stdctx.Background(), f.c, f.ue, s, consumer.CleanupLimits{})
	require.NoError(t, err)
	return shared, s
}

func TestSDMUnsubscribeFailureOutcome(t *testing.T) {
	f := newCleanupFixture(t)
	f.statuses["sdm-subscriptions"] = 500
	plan, s := prepareClosedShared(t, f)
	f.ue.RegistrationMu.Lock()
	out := plan.ExecuteLocked(stdctx.Background(), f.c, f.ue, s)
	f.ue.RegistrationMu.Unlock()
	require.Len(t, out, 2)
	require.False(t, out[0].Remote.Accepted)
	require.Equal(t, 500, out[0].Remote.HTTPStatus)
	require.Error(t, out[0].Remote.Err)
	require.Equal(t, "sdm-1", f.ue.SdmSubscriptionId)
	require.True(t, out[1].Remote.Accepted)
	require.True(t, out[1].LocalDeleted)
	require.Empty(t, f.ue.PolicyAssociationId)
	require.Equal(t, "sdm-1", out[0].Remote.Request.Reference)
}

func TestAMPolicyDeleteFailureOutcome(t *testing.T) {
	f := newCleanupFixture(t)
	f.statuses["policies"] = 503
	plan, s := prepareClosedShared(t, f)
	f.ue.RegistrationMu.Lock()
	out := plan.ExecuteLocked(stdctx.Background(), f.c, f.ue, s)
	f.ue.RegistrationMu.Unlock()
	require.Len(t, out, 2)
	require.True(t, out[0].Remote.Accepted)
	require.True(t, out[0].LocalDeleted)
	require.False(t, out[1].Remote.Accepted)
	require.Equal(t, 503, out[1].Remote.HTTPStatus)
	require.Error(t, out[1].Remote.Err)
	require.Equal(t, "policy-1", f.ue.PolicyAssociationId)
	require.NotNil(t, f.ue.AmPolicyAssociation)
	require.Empty(t, f.ue.SdmSubscriptionId)
}

type cleanupCreateLog struct {
	mu       sync.Mutex
	messages []string
}

func (h *cleanupCreateLog) Levels() []logrus.Level { return logrus.AllLevels }
func (h *cleanupCreateLog) Fire(e *logrus.Entry) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.messages = append(h.messages, e.Message)
	return nil
}

func TestRemoteCreateSuccessLocalPublicationFailure(t *testing.T) {
	h := &cleanupCreateLog{}
	hooks := make(logrus.LevelHooks)
	hooks.Add(h)
	saved := logger.Log.ReplaceHooks(hooks)
	defer logger.Log.ReplaceHooks(saved)
	runCreatePublication(t, true)
	h.mu.Lock()
	defer h.mu.Unlock()
	joined := strings.Join(h.messages, "\n")
	require.Contains(
		t,
		joined,
		"Remote SM context created [pduSessionID:5, ref:urn:uuid:new-5], local publication rejected",
	)
	require.NotContains(t, joined, "create smContext[pduSessionID: 5] Success")
}

// Keep an explicit decoded outcome example free of raw NF payloads/tokens.
func TestCleanupOutcomeContainsNoTokenOrSecurityKeys(t *testing.T) {
	f := newCleanupFixture(t)
	f.session(1, models.AccessType_3_GPP_ACCESS)
	cleanupNRF(t, f, nil)
	p := f.prepare(t)
	s := f.retire(t, p)
	out := f.release(t, p, s)
	b, err := json.Marshal(out)
	require.NoError(t, err)
	require.NotContains(t, string(b), "token-")
	require.NotContains(t, string(b), "Knas")
}

func TestOAuthCancellationWhileRequestInFlight(t *testing.T) {
	f := newCleanupFixture(t)
	sm := f.session(1, models.AccessType_3_GPP_ACCESS)
	entered := make(chan struct{})
	cleanupNRF(
		t,
		f,
		func(_ http.ResponseWriter, r *http.Request) bool { close(entered); <-r.Context().Done(); return true },
	)
	parent, cancel := stdctx.WithCancel(stdctx.Background())
	defer cancel()
	done := make(chan prepareResult, 1)
	go func() {
		p, o, e := PrepareAccessCleanup(parent, f.c, f.ue, models.AccessType_3_GPP_ACCESS, consumer.CleanupLimits{})
		done <- prepareResult{p, o, e}
	}()
	waitAdmissionChannel(t, entered, "NRF request did not enter")
	cancel()
	select {
	case result := <-done:
		require.ErrorIs(t, result.err, stdctx.Canceled)
		require.Nil(t, result.plan)
	case <-time.After(3 * time.Second):
		t.Fatal("OAuth request did not honor caller cancellation")
	}
	now, ok := f.ue.SmContextFindByPDUSessionID(1)
	require.True(t, ok)
	require.Same(t, sm, now)
	require.True(t, f.ue.State[models.AccessType_3_GPP_ACCESS].Is(amf_context.Registered))
}

func TestPreparedOAuthNFIdentityChangeBeforeRetirement(t *testing.T) {
	f := newCleanupFixture(t)
	sm := f.session(1, models.AccessType_3_GPP_ACCESS)
	cleanupNRF(t, f, nil)
	p, prep, err := PrepareAccessCleanup(
		stdctx.Background(),
		f.c,
		f.ue,
		models.AccessType_3_GPP_ACCESS,
		consumer.CleanupLimits{},
	)
	require.NoError(t, err)
	require.False(t, prep.HasFailures())
	f.ue.RegistrationMu.Lock()
	sm.SetSmfID(uuid.NewString())
	err = p.ValidateForRetirementLocked(f.ue)
	f.ue.RegistrationMu.Unlock()
	require.Error(t, err)
	require.True(t, f.ue.State[models.AccessType_3_GPP_ACCESS].Is(amf_context.Registered))
	f.mu.Lock()
	require.Empty(t, f.calls)
	f.mu.Unlock()
}

func TestCleanupResponseRejectsInPlaceReferenceChange(t *testing.T) {
	f := newCleanupFixture(t)
	sm := f.session(1, models.AccessType_3_GPP_ACCESS)
	p := f.prepare(t)
	s := f.retire(t, p)
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(proceed) }) }
	defer unblock()
	t.Cleanup(unblock)
	f.hook = func(_ http.ResponseWriter, _ *http.Request) bool { close(entered); <-proceed; return false }
	done := make(chan RetirementCleanupOutcome, 1)
	go func() { done <- f.release(t, p, s) }()
	waitAdmissionChannel(t, entered, "NF release barrier missing")
	// Deliberately bypass the published-SM writer G contract, to prove the final
	// identity guard is atomic with CAS even when a pointer is reused in place.
	sm.SetSmContextRef("new-reference-in-same-pointer")
	unblock()
	out := <-done
	require.True(t, out.Items[0].Remote.Accepted)
	require.True(t, out.Items[0].LocalCASMiss)
	require.False(t, out.Items[0].LocalDeleted)
	require.True(t, out.UnexpectedTargetReplacement)
	now, ok := f.ue.SmContextFindByPDUSessionID(1)
	require.True(t, ok)
	require.Same(t, sm, now)
	require.Equal(t, "sm-1", out.Items[0].Remote.Request.Reference)
}

func TestSharedCleanupSnapshotReplacement(t *testing.T) {
	f := newCleanupFixture(t)
	plan, s := prepareClosedShared(t, f)
	original := f.ue.PolicyAssociationId
	f.ue.RegistrationMu.Lock()
	f.ue.Lock.Lock()
	f.ue.PolicyAssociationId = "replacement-policy"
	f.ue.Lock.Unlock()
	out := plan.ExecuteLocked(stdctx.Background(), f.c, f.ue, s)
	f.ue.RegistrationMu.Unlock()
	require.NotEmpty(t, out)
	require.Error(t, out[0].LocalErr)
	require.Equal(t, "replacement-policy", f.ue.PolicyAssociationId)
	require.Equal(t, "policy-1", original)
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Empty(t, f.calls)
}

func TestCleanupOutcomeDropsRawNFResponse(t *testing.T) {
	f := newCleanupFixture(t)
	f.session(1, models.AccessType_3_GPP_ACCESS)
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(500)
		if _,
			writeErr := fmt.Fprint(w,
			`{"status":500,"cause":"SYSTEM_FAILURE","detail":"KnasEnc=never-persist-this"}`); writeErr != nil {
			t.Error(writeErr)
		}
		return true
	}
	p := f.prepare(t)
	s := f.retire(t, p)
	out := f.release(t, p, s)
	require.Error(t, out.Items[0].Remote.Err)
	encoded, err := json.Marshal(out)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "RawBody")
	require.NotContains(t, string(encoded), "never-persist-this")
	require.NotContains(t, fmt.Sprintf("%+v", out.Items[0].Remote.Err), "KnasEnc")
}

func TestRetirementCleanupBothAccessDirections(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(target), func(t *testing.T) {
			f := newCleanupFixture(t)
			other := models.AccessType_NON_3_GPP_ACCESS
			if target == other {
				other = models.AccessType_3_GPP_ACCESS
			}
			f.ue.State[target].Set(amf_context.Registered)
			f.ue.State[other].Set(amf_context.Registered)
			f.session(1, target)
			otherSM := f.session(2, other)
			p, _, err := PrepareAccessCleanup(stdctx.Background(), f.c, f.ue, target, consumer.CleanupLimits{})
			require.NoError(t, err)
			f.ue.RegistrationMu.Lock()
			require.NoError(t, p.ValidateForRetirementLocked(f.ue))
			s, err := gmm.RetireAccessLocked(f.ue, target)
			require.NoError(t, err)
			out := p.ReleaseRetiredAccessLocked(stdctx.Background(), f.c, f.ue, &s)
			closeErr := f.ue.TryCloseRetiredUE(&s)
			f.ue.RegistrationMu.Unlock()
			require.Error(t, closeErr)
			require.True(t, out.Items[0].LocalDeleted)
			require.Equal(t, target, out.Items[0].Remote.Request.Access)
			now, ok := f.ue.SmContextFindByPDUSessionID(2)
			require.True(t, ok)
			require.Same(t, otherSM, now)
			require.True(t, f.ue.State[other].Is(amf_context.Registered))
			require.Equal(t, "sdm-1", f.ue.SdmSubscriptionId)
		})
	}
}

func TestPreparedCleanupDoesNotFollowRedirect(t *testing.T) {
	f := newCleanupFixture(t)
	f.session(1, models.AccessType_3_GPP_ACCESS)
	cleanupNRF(t, f, nil)
	redirected := make(chan struct{}, 1)
	receiver := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected <- struct{}{}; w.WriteHeader(204) }),
	)
	receiver.Config.Protocols = new(http.Protocols)
	receiver.Config.Protocols.SetUnencryptedHTTP2(true)
	receiver.Start()
	defer receiver.Close()
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Location", receiver.URL+"/different-nf/ref/release")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(307)
		return true
	}
	p := f.prepare(t)
	s := f.retire(t, p)
	out := f.release(t, p, s)
	require.False(t, out.Items[0].Remote.Accepted)
	require.Equal(t, 307, out.Items[0].Remote.HTTPStatus)
	require.Error(t, out.Items[0].Remote.Err)
	select {
	case <-redirected:
		t.Fatal("bound OAuth request followed a new NF/resource redirect")
	default:
	}
}

func TestOAuthSnapshotRegistrationABAFails(t *testing.T) {
	f := newCleanupFixture(t)
	sm := f.session(1, models.AccessType_3_GPP_ACCESS)
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(proceed) }) }
	defer unblock()
	t.Cleanup(unblock)
	cleanupNRF(t, f, func(_ http.ResponseWriter, _ *http.Request) bool { close(entered); <-proceed; return false })
	t.Cleanup(unblock)
	done := make(chan prepareResult, 1)
	go func() {
		p, o, e := PrepareAccessCleanup(
			stdctx.Background(),
			f.c,
			f.ue,
			models.AccessType_3_GPP_ACCESS,
			consumer.CleanupLimits{},
		)
		done <- prepareResult{p, o, e}
	}()
	waitAdmissionChannel(t, entered, "NRF barrier missing")
	f.ue.RegistrationMu.Lock()
	// Use the same ownership setter/clearer as accepted NAS registration. State,
	// Ran, request slot and exact SM identity return to their captured values.
	f.ue.SetRegistrationRequestForAccess(models.AccessType_3_GPP_ACCESS, &nas_message.RegReq{})
	f.ue.ClearRegistrationRequestData(models.AccessType_3_GPP_ACCESS)
	f.ue.RegistrationMu.Unlock()
	unblock()
	result := <-done
	require.Error(t, result.err)
	require.Nil(t, result.plan)
	require.Nil(t, f.ue.RegistrationRequest)
	require.True(t, f.ue.State[models.AccessType_3_GPP_ACCESS].Is(amf_context.Registered))
	now, ok := f.ue.SmContextFindByPDUSessionID(1)
	require.True(t, ok)
	require.Same(t, sm, now)
	f.mu.Lock()
	require.Empty(t, f.calls)
	f.mu.Unlock()
}

func TestOldPreparedPlanCannotReleaseReregisteredAccess(t *testing.T) {
	f := newCleanupFixture(t)
	sm := f.session(1, models.AccessType_3_GPP_ACCESS)
	p := f.prepare(t)
	old := f.retire(t, p)
	f.ue.RegistrationMu.Lock()
	require.NoError(t, f.ue.ReopenAccessTimersLocked(models.AccessType_3_GPP_ACCESS))
	f.ue.SetRegistrationRequestForAccess(models.AccessType_3_GPP_ACCESS, &nas_message.RegReq{})
	f.ue.ClearRegistrationRequestData(models.AccessType_3_GPP_ACCESS)
	_, err := gmm.RetireAccessLocked(f.ue, models.AccessType_3_GPP_ACCESS)
	require.NoError(t, err)
	out := p.ReleaseRetiredAccessLocked(stdctx.Background(), f.c, f.ue, old)
	f.ue.RegistrationMu.Unlock()
	require.Error(t, out.Err)
	require.False(t, out.MayCheckClosure())
	require.True(t, out.LocalComplete)
	now, ok := f.ue.SmContextFindByPDUSessionID(1)
	require.True(t, ok)
	require.Same(t, sm, now)
	f.mu.Lock()
	require.Empty(t, f.calls)
	f.mu.Unlock()
}

func TestSharedOAuthPreparationSnapshotChanged(t *testing.T) {
	f := newCleanupFixture(t)
	p := f.prepare(t)
	s := f.retire(t, p)
	_ = f.release(t, p, s)
	f.ue.RegistrationMu.Lock()
	require.NoError(t, f.ue.TryCloseRetiredUE(s))
	f.ue.RegistrationMu.Unlock()
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(proceed) }) }
	defer unblock()
	// Block only the first token; changing UDM identity must stop ALL NF sends.
	var first sync.Once
	cleanupNRF(t, f, func(_ http.ResponseWriter, _ *http.Request) bool {
		first.Do(func() { close(entered); <-proceed })
		return false
	})
	t.Cleanup(unblock)
	type sharedResult struct {
		plan *SharedCleanupPlan
		err  error
	}
	done := make(chan sharedResult, 1)
	go func() {
		plan, _, err := PrepareSharedCleanup(stdctx.Background(), f.c, f.ue, s, consumer.CleanupLimits{})
		done <- sharedResult{plan, err}
	}()
	waitAdmissionChannel(t, entered, "shared OAuth barrier missing")
	f.ue.RegistrationMu.Lock()
	f.ue.Lock.Lock()
	f.ue.UdmId = uuid.NewString()
	f.ue.Lock.Unlock()
	f.ue.RegistrationMu.Unlock()
	unblock()
	result := <-done
	require.Error(t, result.err)
	require.Nil(t, result.plan)
	require.Equal(t, "sdm-1", f.ue.SdmSubscriptionId)
	require.Equal(t, "policy-1", f.ue.PolicyAssociationId)
	f.mu.Lock()
	require.Empty(t, f.calls)
	f.mu.Unlock()
}

func TestIncompleteRetirementCannotSendOrDelete(t *testing.T) {
	f := newCleanupFixture(t)
	sm := f.session(1, models.AccessType_3_GPP_ACCESS)
	p := f.prepare(t)
	incomplete := &amf_context.AccessRetirementSnapshot{Access: models.AccessType_3_GPP_ACCESS}
	out := f.release(t, p, incomplete)
	require.Error(t, out.Err)
	require.False(t, out.LocalComplete)
	require.False(t, out.MayCheckClosure())
	require.Equal(t, "sm-1", out.Items[0].Remote.Request.Reference)
	current, ok := f.ue.SmContextFindByPDUSessionID(1)
	require.True(t, ok)
	require.Same(t, sm, current)
	f.mu.Lock()
	require.Empty(t, f.calls)
	f.mu.Unlock()
	// Invalid admission did not consume the plan or mutate Target. A subsequent
	// genuine local retirement may execute it once; duplicate execution cannot send.
	retired := f.retire(t, p)
	success := f.release(t, p, retired)
	require.True(t, success.Items[0].LocalDeleted)
	duplicate := f.release(t, p, retired)
	require.Error(t, duplicate.Err)
	f.mu.Lock()
	require.Len(t, f.calls, 1)
	f.mu.Unlock()
}

func TestSharedCleanupUsesExactPreparedOAuthAudience(t *testing.T) {
	f := newCleanupFixture(t)
	cleanupNRF(t, f, func(_ http.ResponseWriter, r *http.Request) bool {
		id, scope := r.Form.Get("targetNfInstanceId"), r.Form.Get("scope")
		switch id {
		case f.ue.UdmId:
			if scope != "nudm-sdm" {
				t.Errorf("UDM token scope %q", scope)
			}
		case f.ue.PcfId:
			if scope != "npcf-am-policy-control" {
				t.Errorf("PCF token scope %q", scope)
			}
		default:
			t.Errorf("unexpected audience %q", id)
		}
		return false
	})
	plan, s := prepareClosedShared(t, f)
	f.ue.RegistrationMu.Lock()
	out := plan.ExecuteLocked(stdctx.Background(), f.c, f.ue, s)
	f.ue.RegistrationMu.Unlock()
	require.Len(t, out, 2)
	for _, item := range out {
		require.True(t, item.Remote.Accepted)
		require.True(t, item.LocalDeleted)
		require.NoError(t, item.Remote.Err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Len(t, f.calls, 2)
	require.Equal(t, "Bearer token-"+f.ue.UdmId, f.calls[0].Authorization)
	require.Equal(t, "Bearer token-"+f.ue.PcfId, f.calls[1].Authorization)
	require.Equal(t, "sdm-1", out[0].Remote.Request.Reference)
	require.Equal(t, "policy-1", out[1].Remote.Request.Reference)
	require.Empty(t, f.ue.SdmSubscriptionId)
	require.Empty(t, f.ue.PolicyAssociationId)
}

func TestIndependentAccessPlansSurviveOtherRetirement(t *testing.T) {
	f := newCleanupFixture(t)
	f.ue.State[models.AccessType_NON_3_GPP_ACCESS].Set(amf_context.Registered)
	f.session(1, models.AccessType_3_GPP_ACCESS)
	f.session(2, models.AccessType_NON_3_GPP_ACCESS)
	entered, proceed := make(chan struct{}, 2), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(proceed) }) }
	defer unblock()
	cleanupNRF(t, f, func(_ http.ResponseWriter, _ *http.Request) bool { entered <- struct{}{}; <-proceed; return false })
	t.Cleanup(unblock)
	type accessResult struct {
		access models.AccessType
		plan   *AccessCleanupPlan
		err    error
	}
	done := make(chan accessResult, 2)
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		go func(a models.AccessType) {
			p, _, err := PrepareAccessCleanup(stdctx.Background(), f.c, f.ue, a, consumer.CleanupLimits{})
			done <- accessResult{a, p, err}
		}(access)
	}
	for i := 0; i < 2; i++ {
		waitAdmissionChannel(t, entered, "both Access plans must prepare outside G")
	}
	unblock()
	plans := make(map[models.AccessType]*AccessCleanupPlan)
	for i := 0; i < 2; i++ {
		r := <-done
		require.NoError(t, r.err)
		plans[r.access] = r.plan
	}
	var last *amf_context.AccessRetirementSnapshot
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		f.ue.RegistrationMu.Lock()
		p := plans[access]
		require.NoError(t, p.ValidateForRetirementLocked(f.ue))
		s, err := gmm.RetireAccessLocked(f.ue, access)
		require.NoError(t, err)
		result := p.ReleaseRetiredAccessLocked(stdctx.Background(), f.c, f.ue, &s)
		f.ue.RegistrationMu.Unlock()
		require.True(t, result.LocalComplete)
		require.True(t, result.Items[0].Remote.Accepted)
		require.True(t, result.Items[0].LocalDeleted)
		last = &s
	}
	f.ue.RegistrationMu.Lock()
	require.NoError(t, f.ue.TryCloseRetiredUE(last))
	f.ue.RegistrationMu.Unlock()
}
