package callback

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

const testScheduleSupi = "imsi-001010000000099"

// notifyRecorder counts delivered notifications under a mutex; scheduling
// runs a background goroutine (the PERIODIC ticker), so the test and that
// goroutine both touch this concurrently.
type notifyRecorder struct {
	mu    sync.Mutex
	count int
}

func (r *notifyRecorder) hit() {
	r.mu.Lock()
	r.count++
	r.mu.Unlock()
}

func (r *notifyRecorder) get() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

// stubNotifyPipeline bypasses the NRF host check (always-allow) and points
// eventNotifyClient at server's own trusted client, so delivery exercises
// the real HTTP POST without needing a live NRF or a non-loopback host.
// Restored via t.Cleanup.
func stubNotifyPipeline(t *testing.T, server *httptest.Server) {
	t.Helper()
	savedSafe := isNotifyDestinationSafe
	savedClient := eventNotifyClient
	isNotifyDestinationSafe = func(*models.Amf_Comm_ExtAmfEventSubscription, string) bool { return true }
	eventNotifyClient = server.Client()
	t.Cleanup(func() {
		isNotifyDestinationSafe = savedSafe
		eventNotifyClient = savedClient
	})
}

func newScheduleTestUe(t *testing.T) *amf_context.AmfUe {
	t.Helper()
	amfSelf := amf_context.GetSelf()
	amfSelf.ServedGuamiList = []models.Guami{{
		PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"},
		AmfId:  "cafe00",
	}}
	ue := amfSelf.NewAmfUe(testScheduleSupi)
	t.Cleanup(func() { amfSelf.UePool.Delete(testScheduleSupi) })
	return ue
}

// TestStartPeriodicReporting_FiresRepeatedlyThenStopsAtExpiry proves a
// PERIODIC subscription (TS 29.518 AmfEventMode.repPeriod) ticks more than
// once - the original gap in issue #78, where report-building existed but
// nothing ever called it more than once at subscription creation - and
// that it stops ticking once Expiry passes.
func TestStartPeriodicReporting_FiresRepeatedlyThenStopsAtExpiry(t *testing.T) {
	recorder := &notifyRecorder{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.hit()
	}))
	defer server.Close()
	stubNotifyPipeline(t, server)

	savedUnit := periodicReportTickUnit
	periodicReportTickUnit = 10 * time.Millisecond
	t.Cleanup(func() { periodicReportTickUnit = savedUnit })

	ue := newScheduleTestUe(t)
	const subscriptionId = "sub-periodic-1"
	const repPeriodTicks = 1 // RepPeriod * periodicReportTickUnit per fire

	ue.Lock.Lock()
	sub := &amf_context.AmfUeEventSubscription{
		Timestamp: time.Now(),
		EventSubscription: &models.Amf_Comm_ExtAmfEventSubscription{
			EventNotifyUri: server.URL,
			NfId:           testNfId,
			SourceNfType:   models.Nrf_NFMgmt_NFType_PCF,
			EventList:      []models.Amf_EvtExpos_AmfEvent{{Type: models.Amf_EvtExpos_AmfEventType_REACHABILITY_REPORT}},
			Options: &models.Amf_EvtExpos_AmfEventMode{
				Trigger:   models.Amf_EvtExpos_AmfEventTrigger_PERIODIC,
				RepPeriod: repPeriodTicks,
				// Long enough that a slow machine still sees several ticks before it,
				// short enough to keep the test fast.
				Expiry: ptrTime(time.Now().Add(time.Second)),
			},
		},
	}
	ue.EventSubscriptionsInfo[subscriptionId] = sub
	StartPeriodicReporting(ue, subscriptionId, sub)
	ue.Lock.Unlock()

	deadline := time.Now().Add(5 * time.Second)
	for recorder.get() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := recorder.get(); got < 3 {
		t.Fatalf("expected at least 3 periodic notifications, got %d", got)
	}

	// Once Expiry passes the ticker must remove the subscription and stop.
	stillPresent := true
	for time.Now().Before(deadline) {
		ue.Lock.Lock()
		_, stillPresent = ue.EventSubscriptionsInfo[subscriptionId]
		ue.Lock.Unlock()
		if !stillPresent {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if stillPresent {
		t.Fatal("expected the subscription to be removed once Expiry passed")
	}
	time.Sleep(100 * time.Millisecond) // let an in-flight notification finish
	countAtExpiry := recorder.get()
	time.Sleep(200 * time.Millisecond)
	if recorder.get() != countAtExpiry {
		t.Error("expected no further notifications after the subscription expired")
	}
}

// TestFireContinuousEventReport_FiresOnEachCallAndStopsAtMaxReports proves
// a CONTINUOUS subscription delivers once per matching state-change event
// (the GMM hook calls this directly) and stops once RemainReports is
// exhausted, per TS 29.518 AmfEventMode.maxReports.
func TestFireContinuousEventReport_FiresOnEachCallAndStopsAtMaxReports(t *testing.T) {
	recorder := &notifyRecorder{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.hit()
	}))
	defer server.Close()
	stubNotifyPipeline(t, server)

	ue := newScheduleTestUe(t)
	const subscriptionId = "sub-continuous-1"
	remain := int32(2)

	ue.Lock.Lock()
	ue.EventSubscriptionsInfo[subscriptionId] = &amf_context.AmfUeEventSubscription{
		Timestamp:     time.Now(),
		RemainReports: &remain,
		EventSubscription: &models.Amf_Comm_ExtAmfEventSubscription{
			EventNotifyUri: server.URL,
			NfId:           testNfId,
			SourceNfType:   models.Nrf_NFMgmt_NFType_PCF,
			EventList:      []models.Amf_EvtExpos_AmfEvent{{Type: models.Amf_EvtExpos_AmfEventType_REGISTRATION_STATE_REPORT}},
			Options: &models.Amf_EvtExpos_AmfEventMode{
				Trigger:    models.Amf_EvtExpos_AmfEventTrigger_CONTINUOUS,
				MaxReports: 2,
			},
		},
	}
	ue.Lock.Unlock()

	FireContinuousEventReport(ue, models.Amf_EvtExpos_AmfEventType_REGISTRATION_STATE_REPORT)
	waitForCount(t, recorder, 1)
	ue.Lock.Lock()
	_, stillPresent := ue.EventSubscriptionsInfo[subscriptionId]
	ue.Lock.Unlock()
	if !stillPresent {
		t.Fatal("expected the subscription to still be active after 1 of 2 reports")
	}

	FireContinuousEventReport(ue, models.Amf_EvtExpos_AmfEventType_REGISTRATION_STATE_REPORT)
	waitForCount(t, recorder, 2)
	ue.Lock.Lock()
	_, stillPresent = ue.EventSubscriptionsInfo[subscriptionId]
	ue.Lock.Unlock()
	if stillPresent {
		t.Error("expected the subscription to be removed once RemainReports hit 0")
	}

	// A third firing must be a no-op: no subscription left to match.
	FireContinuousEventReport(ue, models.Amf_EvtExpos_AmfEventType_REGISTRATION_STATE_REPORT)
	time.Sleep(100 * time.Millisecond)
	if got := recorder.get(); got != 2 {
		t.Errorf("expected exactly 2 deliveries total, got %d", got)
	}
}

// TestFireContinuousEventReport_IgnoresUnrelatedEventType proves a
// subscription only fires for event types actually in its EventList.
func TestFireContinuousEventReport_IgnoresUnrelatedEventType(t *testing.T) {
	recorder := &notifyRecorder{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.hit()
	}))
	defer server.Close()
	stubNotifyPipeline(t, server)

	ue := newScheduleTestUe(t)
	remain := int32(5)
	ue.Lock.Lock()
	ue.EventSubscriptionsInfo["sub-continuous-2"] = &amf_context.AmfUeEventSubscription{
		Timestamp:     time.Now(),
		RemainReports: &remain,
		EventSubscription: &models.Amf_Comm_ExtAmfEventSubscription{
			EventNotifyUri: server.URL,
			NfId:           testNfId,
			SourceNfType:   models.Nrf_NFMgmt_NFType_PCF,
			EventList:      []models.Amf_EvtExpos_AmfEvent{{Type: models.Amf_EvtExpos_AmfEventType_ACCESS_TYPE_REPORT}},
			Options: &models.Amf_EvtExpos_AmfEventMode{
				Trigger:    models.Amf_EvtExpos_AmfEventTrigger_CONTINUOUS,
				MaxReports: 5,
			},
		},
	}
	ue.Lock.Unlock()

	FireContinuousEventReport(ue, models.Amf_EvtExpos_AmfEventType_REGISTRATION_STATE_REPORT)
	time.Sleep(100 * time.Millisecond)
	if got := recorder.get(); got != 0 {
		t.Errorf("expected no delivery for an event type absent from EventList, got %d", got)
	}
}

func waitForCount(t *testing.T, r *notifyRecorder, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.get() >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d notifications, got %d", want, r.get())
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestRejectDisallowedDial(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "10.0.0.5:443", "169.254.169.254:80", "[::1]:443", "[fd00::1]:443"} {
		if err := rejectDisallowedDial("tcp", addr, nil); err == nil {
			t.Errorf("dial to %s must be rejected", addr)
		}
	}
	if err := rejectDisallowedDial("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("public address must be allowed: %v", err)
	}
	if err := rejectDisallowedDial("tcp", "example.com:443", nil); err == nil {
		t.Error("an unresolved host name must be rejected: Control only ever sees resolved IPs")
	}
}

// TestFirePeriodicReport_StopsWhenUeLeavesPool checks a ticker does not keep
// reporting on a UE that was removed from the AMF's pool.
func TestFirePeriodicReport_StopsWhenUeLeavesPool(t *testing.T) {
	ue := newScheduleTestUe(t)
	ue.Lock.Lock()
	ue.EventSubscriptionsInfo["sub-gone"] = &amf_context.AmfUeEventSubscription{
		EventSubscription: &models.Amf_Comm_ExtAmfEventSubscription{
			EventList: []models.Amf_EvtExpos_AmfEvent{{Type: models.Amf_EvtExpos_AmfEventType_REGISTRATION_STATE_REPORT}},
		},
	}
	ue.Lock.Unlock()

	amf_context.GetSelf().UePool.Delete(testScheduleSupi)
	if firePeriodicReport(ue, "sub-gone") {
		t.Fatal("firePeriodicReport must report false once the UE left the pool")
	}
	ue.Lock.Lock()
	_, still := ue.EventSubscriptionsInfo["sub-gone"]
	ue.Lock.Unlock()
	if still {
		t.Error("the stale subscription entry must be removed")
	}
}

// TestFireContinuousEventReport_DoesNotBlockOnSlowSubscriber checks the call, made from the
// GMM state machine, returns before delivery to a slow subscriber completes.
func TestFireContinuousEventReport_DoesNotBlockOnSlowSubscriber(t *testing.T) {
	release := make(chan struct{})
	delivered := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		delivered <- struct{}{}
	}))
	t.Cleanup(server.Close)
	stubNotifyPipeline(t, server)

	ue := newScheduleTestUe(t)
	remain := int32(5)
	ue.Lock.Lock()
	ue.EventSubscriptionsInfo["sub-slow"] = &amf_context.AmfUeEventSubscription{
		RemainReports: &remain,
		EventSubscription: &models.Amf_Comm_ExtAmfEventSubscription{
			EventNotifyUri: server.URL,
			Options: &models.Amf_EvtExpos_AmfEventMode{
				Trigger: models.Amf_EvtExpos_AmfEventTrigger_CONTINUOUS, MaxReports: 5,
			},
			EventList: []models.Amf_EvtExpos_AmfEvent{{Type: models.Amf_EvtExpos_AmfEventType_REGISTRATION_STATE_REPORT}},
		},
	}
	ue.Lock.Unlock()

	returned := make(chan struct{})
	go func() {
		FireContinuousEventReport(ue, models.Amf_EvtExpos_AmfEventType_REGISTRATION_STATE_REPORT)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("FireContinuousEventReport blocked on a slow subscriber")
	}
	close(release)
	select {
	case <-delivered:
	case <-time.After(5 * time.Second):
		t.Fatal("notification was never delivered")
	}
}

// TestFireContinuousEventReport_SkipsSubscriberAtItsLimit checks a subscriber that already has
// its maximum deliveries in flight is skipped without using up one of its reports, while another
// subscriber is still served.
func TestFireContinuousEventReport_SkipsSubscriberAtItsLimit(t *testing.T) {
	recorder := &notifyRecorder{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.hit()
	}))
	t.Cleanup(server.Close)
	stubNotifyPipeline(t, server)

	for i := 0; i < maxInflightPerSubscriber; i++ {
		if !reserveDelivery("nf-slow") {
			t.Fatal("setup: reservation must succeed below the limit")
		}
	}
	t.Cleanup(func() {
		for i := 0; i < maxInflightPerSubscriber; i++ {
			releaseDelivery("nf-slow")
		}
	})
	if reserveDelivery("nf-slow") {
		t.Fatal("a fifth in-flight delivery for one subscriber must be refused")
	}

	ue := newScheduleTestUe(t)
	slowRemain, otherRemain := int32(5), int32(5)
	newSub := func(nfId string, remain *int32) *amf_context.AmfUeEventSubscription {
		return &amf_context.AmfUeEventSubscription{
			RemainReports: remain,
			EventSubscription: &models.Amf_Comm_ExtAmfEventSubscription{
				EventNotifyUri: server.URL,
				NfId:           nfId,
				Options: &models.Amf_EvtExpos_AmfEventMode{
					Trigger: models.Amf_EvtExpos_AmfEventTrigger_CONTINUOUS, MaxReports: 5,
				},
				EventList: []models.Amf_EvtExpos_AmfEvent{
					{Type: models.Amf_EvtExpos_AmfEventType_REGISTRATION_STATE_REPORT},
				},
			},
		}
	}
	ue.Lock.Lock()
	ue.EventSubscriptionsInfo["sub-slow"] = newSub("nf-slow", &slowRemain)
	ue.EventSubscriptionsInfo["sub-other"] = newSub("nf-other", &otherRemain)
	ue.Lock.Unlock()

	FireContinuousEventReport(ue, models.Amf_EvtExpos_AmfEventType_REGISTRATION_STATE_REPORT)

	deadline := time.Now().Add(3 * time.Second)
	for recorder.get() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := recorder.get(); got != 1 {
		t.Errorf("only the other subscriber must be notified, got %d notification(s)", got)
	}
	ue.Lock.Lock()
	defer ue.Lock.Unlock()
	if slowRemain != 5 {
		t.Errorf("a skipped notification must not use up a report, remaining = %d", slowRemain)
	}
	if otherRemain != 4 {
		t.Errorf("the delivered notification must use one report, remaining = %d", otherRemain)
	}
}
