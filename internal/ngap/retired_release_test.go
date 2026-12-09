package ngap

import (
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	common "github.com/free5gc/amf/internal/gmm/common"
	msg "github.com/free5gc/amf/internal/ngap/message"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

type retiredConn struct {
	ngaptesting.SctpConnStub
	entered, resume chan struct{}
	mu              sync.Mutex
	packet          []byte
	fail            error
	short           bool
}

func (c *retiredConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.packet = append([]byte(nil), b...)
	c.mu.Unlock()
	if c.entered != nil {
		close(c.entered)
		<-c.resume
	}
	if c.fail != nil {
		return 0, c.fail
	}
	if c.short {
		return 0, nil
	}
	return len(b), nil
}

func (c *retiredConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.packet...)
}

type retiredFixture struct {
	ue         *context.AmfUe
	old, other *context.RanUe
	ran        *context.AmfRan
	conn       *retiredConn
	snapshot   context.AccessRetirementSnapshot
	otherSM    *context.SmContext
	guti       string
	tmsi       int32
}

func newRetiredFixture(t *testing.T, access models.AccessType) *retiredFixture {
	t.Helper()
	NewAmfContext(context.GetSelf())
	f := &retiredFixture{conn: &retiredConn{}}
	f.ue = context.GetSelf().NewAmfUe("imsi-208930000001326")
	f.ue.T3512Value = 0
	f.ran = NewAmfRan(f.conn)
	f.ran.AnType = access
	var err error
	f.old, err = f.ran.NewRanUe(41)
	require.NoError(t, err)
	other := models.AccessType_3_GPP_ACCESS
	if other == access {
		other = models.AccessType_NON_3_GPP_ACCESS
	}
	otherRan := NewAmfRan(&ngaptesting.SctpConnStub{})
	otherRan.AnType = other
	f.other, err = otherRan.NewRanUe(42)
	require.NoError(t, err)
	for _, r := range []*context.RanUe{f.old, f.other} {
		f.ue.State[r.Ran.AnType].Set(context.Registered)
		common.AttachRanUeToAmfUeAndReleaseOldIfAny(f.ue, r)
	}
	f.otherSM = context.NewSmContext(5)
	f.otherSM.SetAccessType(other)
	f.ue.StoreSmContext(5, f.otherSM)
	f.ue.SdmSubscriptionId = "keep-sdm"
	f.ue.PolicyAssociationId = "keep-policy"
	f.guti, f.tmsi = f.ue.GetGuti(), f.ue.GetTmsi()
	f.ue.RegistrationMu.Lock()
	f.snapshot, err = gmm.RetireAccessLocked(f.ue, access)
	f.ue.RegistrationMu.Unlock()
	require.NoError(t, err)
	require.True(t, f.snapshot.LocalComplete)
	require.NotNil(t, f.snapshot.RetiredRanUe())
	t.Cleanup(func() {
		if removeErr := f.old.Remove(); removeErr != nil {
			t.Error(removeErr)
		}
		if removeErr := f.other.Remove(); removeErr != nil {
			t.Error(removeErr)
		}
		f.ue.Remove()
	})
	return f
}

func (f *retiredFixture) assertOther(t *testing.T) {
	t.Helper()
	sm, ok := f.ue.SmContextFindByPDUSessionID(5)
	require.True(t, ok)
	require.Same(t, f.otherSM, sm)
	require.Equal(t, "keep-sdm", f.ue.SdmSubscriptionId)
	require.Equal(t, "keep-policy", f.ue.PolicyAssociationId)
	require.Equal(t, f.guti, f.ue.GetGuti())
	require.Equal(t, f.tmsi, f.ue.GetTmsi())
	require.Same(t, f.other, f.ue.GetRanUe(f.other.Ran.AnType))
	require.Same(t, f.ue, f.other.GetAmfUe())
	require.True(t, f.ue.State[f.other.Ran.AnType].Is(context.Registered))
	require.Same(t, f.other, context.GetSelf().RanUeFindByAmfUeNgapID(f.other.AmfUeNgapId))
	pooled, ok := context.GetSelf().AmfUeFindBySupi(f.ue.Supi)
	require.True(t, ok)
	require.Same(t, f.ue, pooled)
}

func retiredAwait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("retired release operation blocked")
	}
}

func (f *retiredFixture) complete() {
	dispatchMain(
		f.ran,
		&ngapMessage.UEContextReleaseComplete{
			AMFUENGAPID: &ngapType.AMFUENGAPID{Value: f.old.AmfUeNgapId},
			RANUENGAPID: &ngapType.RANUENGAPID{Value: f.old.RanUeNgapId},
		},
		nil,
	)
}

func TestRetiredReleaseCauseAndExactOldIDs(t *testing.T) {
	for _, a := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(a), func(t *testing.T) {
			f := newRetiredFixture(t, a)
			out, err := msg.SendRetiredUEContextReleaseCommand(f.snapshot.RetiredRanUe())
			require.NoError(t, err)
			require.True(t, out.SendSuccess)
			require.True(t, out.Pending)
			require.False(t, out.Complete)
			p, err := ngapMessage.Parse(f.conn.bytes())
			require.NoError(t, err)
			command := p.(*ngapMessage.UEContextReleaseCommand)
			require.EqualValues(t, 44, command.Cause.Choice.(*ngapType.CauseRadioNetwork).Value)
			pair := command.UENGAPIDs.Choice.(*ngapType.UENGAPIDPair)
			require.Equal(t, f.old.AmfUeNgapId, pair.AMFUENGAPID.Value)
			require.Equal(t, f.old.RanUeNgapId, pair.RANUENGAPID.Value)
			require.Same(t, f.old, context.GetSelf().RanUeFindByAmfUeNgapID(f.old.AmfUeNgapId), "send is not completion")
			f.complete()
			require.True(t, f.old.RetiredReleaseStatus().Complete)
			require.False(t, f.old.ReleasePending.Load())
			f.assertOther(t)
		})
	}
}

func TestRetiredLateCompleteKeepsReplacement(t *testing.T) {
	for _, a := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(a), func(t *testing.T) {
			f := newRetiredFixture(t, a)
			_, err := msg.SendRetiredUEContextReleaseCommand(f.snapshot.RetiredRanUe())
			require.NoError(t, err)
			replacement, err := f.ran.NewRanUe(f.old.RanUeNgapId)
			require.NoError(t, err)
			t.Cleanup(func() {
				if removeErr := replacement.Remove(); removeErr != nil {
					t.Error(removeErr)
				}
			})
			f.ue.RegistrationMu.Lock()
			require.NoError(t, f.ue.ReopenAccessTimersLocked(a))
			common.AttachRanUeToAmfUeAndReleaseOldIfAnyLocked(f.ue, replacement)
			f.ue.RegistrationMu.Unlock()
			f.complete()
			require.Same(t, replacement, f.ue.GetRanUe(a))
			require.Same(t, replacement, f.ran.RanUeFindByRanUeNgapID(replacement.RanUeNgapId))
			f.assertOther(t)
			require.NoError(t, f.old.Remove())
			require.Same(t, replacement, f.ue.GetRanUe(a))
		})
	}
}

func TestRetiredLocalReleaseRoutes(t *testing.T) {
	for _, a := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(a), func(t *testing.T) {
			for _, route := range []string{"local", "invalidAP", "reset", "sctpLoss"} {
				t.Run(route, func(t *testing.T) {
					f := newRetiredFixture(t, a)
					switch route {
					case "local":
						require.True(t, completeUeContextRelease(f.ran, f.old))
					case "invalidAP":
						removeRanUeByInvalidId(f.ran, f.old, "test")
					case "reset":
						handleNGResetMain(
							f.ran,
							&ngapType.Cause{Choice: &ngapType.CauseMisc{Value: ngapType.CauseMiscPresentUnspecified}},
							&ngapType.ResetType{Choice: &ngapType.ResetAll{Value: ngapType.ResetAllPresentResetAll}},
						)
					case "sctpLoss":
						removeRan(f.ran)
					}
					require.Nil(t, context.GetSelf().RanUeFindByAmfUeNgapID(f.old.AmfUeNgapId))
					require.True(t, f.old.RetiredReleaseStatus().LocalRelease)
					f.assertOther(t)
				})
			}
		})
	}
}

func TestRetiredConcurrentCompleteRemove(t *testing.T) {
	f := newRetiredFixture(t, models.AccessType_3_GPP_ACCESS)
	_, err := msg.SendRetiredUEContextReleaseCommand(f.snapshot.RetiredRanUe())
	require.NoError(t, err)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			<-start
			if i%2 == 0 {
				_, e := f.old.CompleteRetiredRelease(f.ran, false)
				if e != nil {
					t.Error(e)
				}
			} else if e := f.old.Remove(); e != nil {
				t.Error(e)
			}
		})
	}
	close(start)
	wg.Wait()
	require.False(t, f.old.ReleasePending.Load())
	require.False(t, f.old.RetiredReleaseStatus().Pending)
	f.assertOther(t)
}

func TestRetiredReleasePendingAndSendFailure(t *testing.T) {
	for _, mode := range []string{"transport", "shortWrite", "successNoComplete"} {
		t.Run(mode, func(t *testing.T) {
			f := newRetiredFixture(t, models.AccessType_NON_3_GPP_ACCESS)
			if mode == "transport" {
				f.conn.fail = errors.New("transport failed")
			}
			if mode == "shortWrite" {
				f.conn.short = true
			}
			out, err := msg.SendRetiredUEContextReleaseCommand(f.snapshot.RetiredRanUe())
			if mode == "successNoComplete" {
				require.NoError(t, err)
				require.True(t, out.SendSuccess)
			} else {
				require.Error(t, err)
				require.False(t, out.SendSuccess)
				require.NotEmpty(t, out.Failure)
				if mode == "shortWrite" {
					require.ErrorIs(t, err, io.ErrShortWrite)
				}
			}
			require.True(t, out.Attempted)
			require.True(t, out.Pending)
			require.False(t, out.Complete)
			require.True(t, f.old.ReleasePending.Load())
			_, err = msg.SendRetiredUEContextReleaseCommand(f.snapshot.RetiredRanUe())
			require.Error(t, err, "no implicit retry")
			f.assertOther(t)
		})
	}
}

func TestBlockedRetiredWriteDoesNotHoldUEGate(t *testing.T) {
	f := newRetiredFixture(t, models.AccessType_3_GPP_ACCESS)
	f.conn.entered = make(chan struct{})
	f.conn.resume = make(chan struct{})
	var once sync.Once
	resume := func() { once.Do(func() { close(f.conn.resume) }) }
	t.Cleanup(resume)
	sent := make(chan struct{})
	go func() {
		_, err := msg.SendRetiredUEContextReleaseCommand(f.snapshot.RetiredRanUe())
		if err != nil {
			t.Error(err)
		}
		close(sent)
	}()
	retiredAwait(t, f.conn.entered)
	require.True(t, f.old.ReleasePending.Load())
	// Complete and Remove may wait for S, but cannot monopolize G.
	completed := make(chan struct{})
	go func() { f.complete(); close(completed) }()
	registration := make(chan struct{})
	go func() {
		f.ue.RegistrationMu.Lock()
		defer f.ue.RegistrationMu.Unlock()
		replacement, e := f.ran.NewRanUe(43)
		if e != nil {
			t.Error(e)
			close(registration)
			return
		}
		if e = f.ue.ReopenAccessTimersLocked(f.ran.AnType); e != nil {
			t.Error(e)
		}
		common.AttachRanUeToAmfUeAndReleaseOldIfAnyLocked(f.ue, replacement)
		close(registration)
	}()
	retiredAwait(t, registration)
	require.Same(t, f.old, context.GetSelf().RanUeFindByAmfUeNgapID(f.old.AmfUeNgapId))
	select {
	case <-completed:
		t.Fatal("Complete bypassed the send lease")
	default:
	}
	replacement := f.ue.GetRanUe(f.ran.AnType)
	require.NotSame(t, f.old, replacement)
	t.Cleanup(func() {
		if removeErr := replacement.Remove(); removeErr != nil {
			t.Error(removeErr)
		}
	})
	resume()
	retiredAwait(t, sent)
	retiredAwait(t, completed)
	f.assertOther(t)
}

// Run real authenticated NAS handoff while the old non-3GPP transport is blocked.
func TestBlockedRetiredWriteAllowsNASRegistration(t *testing.T) {
	_, ue, a, request := admissionRadio(t)
	ue.StopT3513() // registeredVictim intentionally supplies a legacy unscoped paging fixture.
	target := models.AccessType_NON_3_GPP_ACCESS
	conn := &retiredConn{entered: make(chan struct{}), resume: make(chan struct{})}
	var once sync.Once
	resume := func() { once.Do(func() { close(conn.resume) }) }
	t.Cleanup(resume)
	ran := NewAmfRan(conn)
	ran.AnType = target
	old, err := ran.NewRanUe(1326)
	require.NoError(t, err)
	t.Cleanup(func() {
		if removeErr := old.Remove(); removeErr != nil {
			t.Error(removeErr)
		}
	})
	ue.RegistrationMu.Lock()
	ue.State[target].Set(context.Registered)
	common.AttachRanUeToAmfUeAndReleaseOldIfAnyLocked(ue, old)
	snapshot, err := gmm.RetireAccessLocked(ue, target)
	ue.RegistrationMu.Unlock()
	require.NoError(t, err)
	sent := make(chan struct{})
	go func() {
		_, e := msg.SendRetiredUEContextReleaseCommand(snapshot.RetiredRanUe())
		if e != nil {
			t.Error(e)
		}
		close(sent)
	}()
	retiredAwait(t, conn.entered)
	awaitAdmission(t, completeAdmission(t, a, request))
	require.Same(t, ue, a.ranUe.GetAmfUe())
	require.True(t, ue.State[models.AccessType_3_GPP_ACCESS].Is(context.ContextSetup))
	resume()
	retiredAwait(t, sent)
}

func TestRetiredInvalidAPIDKeepsReplacement(t *testing.T) {
	for _, a := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(a), func(t *testing.T) {
			f := newRetiredFixture(t, a)
			replacement, err := f.ran.NewRanUe(99)
			require.NoError(t, err)
			t.Cleanup(func() {
				if removeErr := replacement.Remove(); removeErr != nil {
					t.Error(removeErr)
				}
			})
			f.ue.RegistrationMu.Lock()
			require.NoError(t, f.ue.ReopenAccessTimersLocked(a))
			common.AttachRanUeToAmfUeAndReleaseOldIfAnyLocked(f.ue, replacement)
			f.ue.RegistrationMu.Unlock()
			// Inconsistent remote ID: local handling of old identity cannot select the new one.
			dispatchMain(
				f.ran,
				&ngapMessage.UEContextReleaseComplete{
					AMFUENGAPID: &ngapType.AMFUENGAPID{Value: f.old.AmfUeNgapId},
					RANUENGAPID: &ngapType.RANUENGAPID{Value: replacement.RanUeNgapId},
				},
				nil,
			)
			require.Nil(t, context.GetSelf().RanUeFindByAmfUeNgapID(f.old.AmfUeNgapId))
			require.Same(t, replacement, f.ue.GetRanUe(a))
			require.Same(t, replacement, f.ran.RanUeFindByRanUeNgapID(99))
			f.assertOther(t)
		})
	}
}
