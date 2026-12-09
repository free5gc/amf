package processor

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

type admissionLogHook struct {
	match string
	done  chan struct{}
	once  sync.Once
}

func (h *admissionLogHook) Levels() []logrus.Level { return logrus.AllLevels }
func (h *admissionLogHook) Fire(e *logrus.Entry) error {
	if strings.Contains(e.Message, h.match) {
		h.once.Do(func() { close(h.done) })
	}
	return nil
}

func waitAdmissionChannel(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(4 * time.Second):
		t.Fatal(what)
	}
}

func TestDuplicateCreateDoesNotJoinHTTP(t *testing.T) {
	ue, _ := newSmContextStatusTestUe(t, true)
	hook := &admissionLogHook{match: "Create PDU session[5] after the duplicated one failed", done: make(chan struct{})}
	hooks := make(logrus.LevelHooks)
	hooks.Add(hook)
	saved := logger.Log.ReplaceHooks(hooks)
	defer logger.Log.ReplaceHooks(saved)
	ue.RegistrationMu.Lock()
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		require.Nil(t, (&Processor{}).SmContextStatusNotifyProcedure(ue.Supi, 5, releasedNotification()))
	}()
	// This is the real processor callback path, including its real queued worker.
	// Existing Phase3 cross-NF tests additionally exercise the HTTP server/URI.
	waitAdmissionChannel(t, returned, "status callback joined a queued G waiter")
	replacement := context.NewSmContext(5)
	replacement.SetAccessType(models.AccessType_NON_3_GPP_ACCESS)
	require.True(t, ue.TryStoreSmContext(5, replacement))
	ue.RegistrationMu.Unlock()
	waitAdmissionChannel(t, hook.done, "queued worker did not revalidate replacement")
	current, ok := ue.SmContextFindByPDUSessionID(5)
	require.True(t, ok)
	require.Same(t, replacement, current)
}

// Real SMF Release is suspended until the processor callback finishes. This
// reproduces the cross-NF wait graph while G is held, with no timing sleeps.
func TestSMStatusCallbackDuringRelease(t *testing.T) { runCallbackDuringRelease(t, false) }
func TestN1N2CallbackDuringRelease(t *testing.T)     { runCallbackDuringRelease(t, true) }
func runCallbackDuringRelease(t *testing.T, n1n2 bool) {
	ue, _ := newSmContextStatusTestUe(t, false)
	if n1n2 {
		ue.State[models.AccessType_3_GPP_ACCESS].Set(context.Registered)
		ran := &context.RanUe{
			Ran: &context.AmfRan{
				AnType: models.AccessType_3_GPP_ACCESS,
				Conn:   &lockedConn{},
				Log:    logger.NgapLog,
			},
			Log:                 logger.NgapLog,
			InitialContextSetup: true,
		}
		ue.AttachRanUe(ran)
		ue.AccessAndMobilitySubscriptionData = &models.Udm_SDM_AccessAndMobilitySubscriptionData{
			SubscribedUeAmbr: &models.AmbrRm{Uplink: "1 Gbps", Downlink: "1 Gbps"},
		}
	}
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	nf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	nf.Config.Protocols = new(http.Protocols)
	nf.Config.Protocols.SetUnencryptedHTTP2(true)
	nf.Start()
	defer func() { unblock(); nf.Close() }()
	sm, _ := ue.SmContextFindByPDUSessionID(5)
	sm.SetSmfUri(nf.URL)
	sm.SetSmContextRef("release-5")
	ue.RegistrationMu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		p, e := consumer.GetConsumer().SendReleaseSmContextRequest(ue, sm, nil, "", nil)
		if p != nil || e != nil {
			t.Errorf("release %v %v", p, e)
		}
	}()
	waitAdmissionChannel(t, entered, "release never reached SMF")
	callbackDone := make(chan struct{})
	go func() {
		defer close(callbackDone)
		if n1n2 {
			request := newPduResSetupReq()
			request.JsonData.PduSessionId = 5
			request.JsonData.N2InfoContainer.SmInfo.PduSessionId = 5
			response, _, problem, transferErr := (&Processor{}).N1N2MessageTransferProcedure(ue.Supi, "", request)
			if response == nil || problem != nil || transferErr != nil {
				t.Errorf("N1N2 callback %v %v %v", response, problem, transferErr)
			}
		} else if p := (&Processor{}).SmContextStatusNotifyProcedure(ue.Supi, 5, releasedNotification()); p != nil {
			t.Errorf("callback %v", p)
		}
	}()
	waitAdmissionChannel(t, callbackDone, "status callback waited G")
	unblock()
	waitAdmissionChannel(t, done, "release did not finish after callback")
	ue.RegistrationMu.Unlock()
	_, ok := ue.SmContextFindByPDUSessionID(5)
	require.False(t, ok)
}

func TestCreateDoesNotHoldUELockAcrossSMF(t *testing.T)  { runCreatePublication(t, false) }
func TestCreatePublicationKeepsReplacement(t *testing.T) { runCreatePublication(t, true) }
func runCreatePublication(t *testing.T, replace bool) {
	const access = models.AccessType_3_GPP_ACCESS
	ue := newCountTestUe(t, "imsi-208930000004007")
	ue.SecurityContextAvailable = false
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var nf *httptest.Server
	nf = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			if _, writeErr := fmt.Fprintf(w, `{"nfInstances":[{"nfInstanceId":"SMF-admission","nfType":"SMF",`+
				`"nfStatus":"REGISTERED","nfServices":[{"serviceInstanceId":"smf-pdu",`+
				`"serviceName":"nsmf-pdusession","nfServiceStatus":"REGISTERED","scheme":"http",`+
				`"ipEndPoints":[{"ipv4Address":"127.0.0.1","port":%d}],`+
				`"versions":[{"apiVersionInUri":"v1","apiFullVersion":"1.0.0"}]}]}]}`,
				nf.Listener.Addr().(*net.TCPAddr).Port); writeErr != nil {
				t.Error(writeErr)
			}
			return
		}
		close(entered)
		<-release
		w.Header().Set("Location", nf.URL+"/nsmf-pdusession/v1/sm-contexts/new-5")
		w.WriteHeader(http.StatusCreated)
		if _, writeErr := fmt.Fprint(w, `{}`); writeErr != nil {
			t.Error(writeErr)
		}
	}))
	nf.Config.Protocols = new(http.Protocols)
	nf.Config.Protocols.SetUnencryptedHTTP2(true)
	nf.Start()
	defer func() { unblock(); nf.Close() }()
	slice := models.Snssai{Sst: 1, Sd: "010203"}
	ue.AllowedNssai[access] = []models.Nssf_NSSel_AllowedSnssai{
		{AllowedSnssai: &slice, NsiInformationList: []models.Nssf_NSSel_NsiInformation{{NrfId: nf.URL}}},
	}
	request := &nas_message.ULNASTransport{SNSSAI: &ie.SNSSAI{SST: 1, SD: "010203"}, DNN: &ie.DNN{Value: "internet"}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		created, e := gmm.CreatePDUSession(request, ue, access, 5, []byte{0x2e, 5, 1, 0xc1})
		if replace {
			if created || e == nil {
				t.Errorf("create overwrote replacement: %v %v", created, e)
			}
		} else if e != nil || !created {
			t.Errorf("create %v %v", created, e)
		}
	}()
	waitAdmissionChannel(t, entered, "create did not reach SMF")
	lockAvailable := make(chan struct{})
	go func() { ue.Lock.Lock(); close(lockAvailable); ue.Lock.Unlock() }()
	waitAdmissionChannel(t, lockAvailable, "Create held L across SMF")
	var replacement *context.SmContext
	if replace {
		replacement = context.NewSmContext(5)
		replacement.SetAccessType(access)
		replacement.SetSmContextRef("replacement-5")
		require.True(t, ue.TryStoreSmContext(5, replacement))
	}
	unblock()
	waitAdmissionChannel(t, done, "SM create did not finish")
	sm, ok := ue.SmContextFindByPDUSessionID(5)
	require.True(t, ok)
	if replace {
		require.Same(t, replacement, sm)
	} else {
		require.Equal(t, "urn:uuid:new-5", sm.SmContextRef())
	}
}

type n1ImportHook struct {
	done, workerDone chan struct{}
	private          chan bool
	once             sync.Once
}

func (h *n1ImportHook) Levels() []logrus.Level { return logrus.AllLevels }
func (h *n1ImportHook) Fire(e *logrus.Entry) error {
	if strings.HasPrefix(e.Message, "New AmfUe [supi:imsi-208930000004008]") {
		ue, ok := context.GetSelf().AmfUeFindBySupi("imsi-208930000004008")
		if ok {
			h.private <- ue.IsPrivateRegistrationContext()
			ue.Remove()
			close(h.done)
		}
	}
	if e.Message == "N1 import context closed or replaced before admission" {
		h.once.Do(func() { close(h.workerDone) })
	}
	return nil
}

func TestN1ImportPublishedContextIsNotPrivate(t *testing.T) {
	self := context.GetSelf()
	saved := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = saved })
	id := &models.GlobalRanNodeId{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, N3IwfId: "1234"}
	conn := &lockedConn{}
	ran := &context.AmfRan{
		AnType:     models.AccessType_NON_3_GPP_ACCESS,
		RanPresent: context.RanPresentN3IwfId,
		RanId:      id,
		Conn:       conn,
		Log:        logger.NgapLog,
	}
	ru, err := ran.NewRanUe(1)
	require.NoError(t, err)
	self.AmfRanPool.Store(conn, ran)
	t.Cleanup(func() {
		self.AmfRanPool.Delete(conn)
		if removeErr := ru.Remove(); removeErr != nil {
			t.Error(removeErr)
		}
	})
	h := &n1ImportHook{done: make(chan struct{}), workerDone: make(chan struct{}), private: make(chan bool, 1)}
	hooks := make(logrus.LevelHooks)
	hooks.Add(h)
	savedHooks := logger.Log.ReplaceHooks(hooks)
	defer logger.Log.ReplaceHooks(savedHooks)
	apid := int32(1)
	request := models.N1MessageNotifyRequestBody{JsonData: &models.Amf_Comm_N1MessageNotification{
		RegistrationCtxtContainer: &models.Amf_Comm_RegistrationContextContainer{
			UeContext: &models.Amf_Comm_UeContext{Supi: "imsi-208930000004008"}, RanNodeId: id,
			UserLocation:   &models.UserLocation{},
			AnType:         models.AccessType_NON_3_GPP_ACCESS,
			InitialAmfName: "source-amf",
			AnN2ApId:       &apid,
		},
	}}
	require.Nil(t, (&Processor{}).N1MessageNotifyProcedure(request))
	waitAdmissionChannel(t, h.done, "N1 import did not publish context")
	require.False(t, <-h.private, "SUPI constructor has published this UE; it cannot nest as private P")
	waitAdmissionChannel(t, h.workerDone, "N1 import did not revalidate closing after G")
	require.Nil(t, ru.GetAmfUe(), "closed imported UE was revived by attach")
}
