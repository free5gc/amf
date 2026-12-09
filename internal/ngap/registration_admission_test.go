package ngap

import (
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

func admissionRadio(t *testing.T) (*corePeers, *context.AmfUe, *air, *nas_message.RegReq) {
	t.Helper()
	previous := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previous })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	NewAmfContext(context.GetSelf())
	peers := newCorePeers(t, victimSupi)
	context.GetSelf().NrfUri = peers.URL
	canonical := registeredVictim(t, peers)
	a := newAir(t, models.AccessType_3_GPP_ACCESS)
	request := unverifiedRegistrationRequest(ie.RegType_MobilityRegUpdating, bindingGuti)
	a.initialUEMessage(staleProtected(t, request), bindingFiveGSTmsi, true)
	provisional := a.ranUe.GetAmfUe()
	require.NotSame(t, canonical, provisional)
	t.Cleanup(provisional.Remove)
	require.True(t, provisional.IsPrivateRegistrationContext())
	a.authenticate(akaResStar)
	return peers, canonical, a, request
}

func completeAdmission(t *testing.T, a *air, request *nas_message.RegReq) <-chan struct{} {
	t.Helper()
	a.ueSec.UplinkCount.Set(0, 0)
	pdu := a.protected(
		&nas_message.SecModeComplete{NASMsgCntr: &ie.NASMsgCntr{Contents: plainNas(t, request)}},
		nas_message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx,
	)
	done := make(chan struct{})
	go func() { a.uplink(pdu); close(done) }()
	return done
}

func awaitAdmission(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("NAS/ContextSetup re-entered RegistrationMu")
	}
}

func TestContextSetupDoesNotRelockRegistration(t *testing.T) {
	_, canonical, a, request := admissionRadio(t)
	done := completeAdmission(t, a, request)
	awaitAdmission(t, done)
	require.Same(t, canonical, a.ranUe.GetAmfUe())
	require.True(t, canonical.State[models.AccessType_3_GPP_ACCESS].Is(context.ContextSetup))
	require.NotNil(t, canonical.GetRanUe(models.AccessType_3_GPP_ACCESS))
}

func TestOtherRegistrationDuringRetirement(t *testing.T) {
	peers, canonical, a, request := admissionRadio(t)
	other := models.AccessType_3_GPP_ACCESS
	target := models.AccessType_NON_3_GPP_ACCESS
	canonical.State[target].Set(context.Registered)
	peers.supportRegistration.Store(true)
	entered, release := make(chan struct{}), make(chan struct{})
	peers.beforeUECMRegistration = func() { close(entered); <-release }
	done := completeAdmission(t, a, request)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("registration did not reach PCF barrier")
	}
	retired := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		canonical.RegistrationMu.Lock()
		defer canonical.RegistrationMu.Unlock()
		snapshot, err := gmm.RetireAccessLocked(canonical, target)
		if err == nil && !snapshot.LocalComplete {
			t.Error("retirement incomplete")
		}
		retired <- err
	}()
	<-started
	// NAS owns G while awaiting PCF. Retirement cannot mutate Target before it returns.
	require.True(t, canonical.State[target].Is(context.Registered))
	close(release)
	awaitAdmission(t, done)
	select {
	case err := <-retired:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("retirement never admitted")
	}
	require.Same(t, canonical, a.ranUe.GetAmfUe())
	require.True(t, canonical.State[other].Is(context.ContextSetup))
	require.True(t, canonical.State[target].Is(context.Deregistered))
	require.NotNil(t, canonical.RegistrationRequest)
	require.True(t, canonical.AccessAdmitted(other))
	require.False(t, canonical.AccessAdmitted(target))
}

func TestNewRegistrationReopensRetiredAccess(t *testing.T) {
	previous := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previous })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	NewAmfContext(context.GetSelf())
	peers := newCorePeers(t, victimSupi)
	context.GetSelf().NrfUri = peers.URL
	canonical := registeredVictim(t, peers)
	canonical.StopT3513() // bindingVictim's legacy paging fixture has no scope.
	target := models.AccessType_3_GPP_ACCESS
	other := models.AccessType_NON_3_GPP_ACCESS
	canonical.State[other].Set(context.Registered)
	canonical.RegistrationMu.Lock()
	snapshot, err := gmm.RetireAccessLocked(canonical, target)
	canonical.RegistrationMu.Unlock()
	require.NoError(t, err)
	require.True(t, snapshot.LocalComplete)
	require.False(t, canonical.AccessAdmitted(target))
	a := newAir(t, target)
	request := unverifiedRegistrationRequest(ie.RegType_InitialReg, bindingGuti)
	a.initialUEMessage(staleProtected(t, request), bindingFiveGSTmsi, true)
	provisional := a.ranUe.GetAmfUe()
	require.NotSame(t, canonical, provisional)
	t.Cleanup(provisional.Remove)
	require.False(t, canonical.AccessAdmitted(target), "unverified NAS must not reopen")
	a.authenticate(akaResStar)
	require.False(t, canonical.AccessAdmitted(target), "authentication alone is not security-mode completion")
	awaitAdmission(t, completeAdmission(t, a, request))
	require.True(t, canonical.AccessAdmitted(target))
	require.Same(t, canonical, a.ranUe.GetAmfUe())
	require.True(t, canonical.State[other].Is(context.Registered))
	// Core peers intentionally reject initial UDM registration. This tests lawful
	// reopening/attachment, not a claim that UDM registration or NF cleanup succeeds.
}

// A completion queued on old.G must not clear a reverse link transferred to a
// different UE before the gate opens. This is an association check, not the
// Phase4F send/remove lease for a RanUe being reused after this check.
func TestCompletionRevalidatesReverseOwnerAfterGate(t *testing.T) {
	NewAmfContext(context.GetSelf())
	ran := NewAmfRan(new(ngaptesting.SctpConnStub))
	ru, err := ran.NewRanUe(1)
	require.NoError(t, err)
	old := context.GetSelf().NewAmfUe("imsi-208930000004009")
	t.Cleanup(old.Remove)
	newer := context.GetSelf().NewAmfUe("imsi-208930000004010")
	t.Cleanup(newer.Remove)
	old.AttachRanUe(ru)
	ru.ReleaseAction = context.UeContextReleaseUeContext
	ru.ReleasePending.Store(true)
	entered, done := make(chan struct{}), make(chan struct{})
	hooks := make(logrus.LevelHooks)
	hooks.Add(logHookFunc(func(e *logrus.Entry) {
		if e.Message == "Release UE[imsi-208930000004009] Context : Release Ue Context" {
			close(entered)
		}
	}))
	saved := logger.Log.ReplaceHooks(hooks)
	defer logger.Log.ReplaceHooks(saved)
	old.RegistrationMu.Lock()
	go func() { handleUEContextReleaseCompleteMain(ran, ru, nil, nil, nil, nil); close(done) }()
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("completion did not reach gate")
	}
	// Explicit association transfer under the receiving UE gate, before old.G opens.
	newer.RegistrationMu.Lock()
	newer.AttachRanUe(ru)
	newer.RegistrationMu.Unlock()
	old.RegistrationMu.Unlock()
	awaitAdmission(t, done)
	require.Same(t, newer, ru.GetAmfUe())
	require.Same(t, ru, context.GetSelf().RanUeFindByAmfUeNgapID(ru.AmfUeNgapId))
	// Old fixture must relinquish its obsolete forward slot before its full cleanup.
	old.DetachRanUe(ran.AnType, ru)
}

func TestOtherRegistrationQueuedBehindRetirement(t *testing.T) {
	_, canonical, a, request := admissionRadio(t)
	target := models.AccessType_NON_3_GPP_ACCESS
	canonical.State[target].Set(context.Registered)
	canonical.StopT3513()
	canonical.StartT3513(
		factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4},
		func(int32) {},
		func() {},
		context.SingleAccessTimerScope(models.AccessType_3_GPP_ACCESS, nil),
	)
	canonical.RegistrationMu.Lock()
	snapshot, err := gmm.RetireAccessLocked(canonical, target)
	if err != nil {
		canonical.RegistrationMu.Unlock()
		t.Fatal(err)
	}
	require.True(t, snapshot.LocalComplete)
	// The real security-mode completion reaches canonical admission after the
	// target fence is published. Only Other is permitted through that admission.
	done := completeAdmission(t, a, request)
	canonical.RegistrationMu.Unlock()
	awaitAdmission(t, done)
	require.Same(t, canonical, a.ranUe.GetAmfUe())
	require.True(t, canonical.State[models.AccessType_3_GPP_ACCESS].Is(context.ContextSetup))
	require.True(t, canonical.State[target].Is(context.Deregistered))
	require.False(t, canonical.AccessAdmitted(target))
	require.True(t, canonical.AccessAdmitted(models.AccessType_3_GPP_ACCESS))
}
