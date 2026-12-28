package ngap

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	nas_message "github.com/free5gc/nas/message"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

func TestInitialUEMessageRejectsCapturedULTransport(t *testing.T) {
	amfSelf := context.GetSelf()
	NewAmfContext(amfSelf)
	prevConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = prevConfig })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)

	var forwarded atomic.Int32
	smf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte("{}")); err != nil {
			t.Errorf("SMF response write: %v", err)
		}
	}))
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	smf.Config.Protocols = protocols
	smf.Start()
	t.Cleanup(smf.Close)

	ue := bindingVictim(t, true)
	t.Cleanup(ue.Remove)
	smContext := context.NewSmContext(1)
	smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)
	smContext.SetSnssai(models.Snssai{Sst: 1, Sd: "010203"})
	smContext.SetSmfUri(smf.URL)
	smContext.SetSmContextRef("sm-context-1")
	ue.StoreSmContext(1, smContext)

	// Reuse #1734's captured body, protected with the binding fixture's keys instead of the unavailable capture keys.
	body, err := hex.DecodeString("7e00670100062e0103d159241201")
	require.NoError(t, err)
	msg, err := nas_message.Parse(body, nil)
	require.NoError(t, err)
	conn := new(ngaptesting.SctpConnStub)
	ran := NewAmfRan(conn)
	t.Cleanup(ran.Remove)
	initial := BuildInitialUEMessage(t, 1, bindingNas(t, msg, "ciphered"), bindingFiveGSTmsi)
	dispatchMain(ran, initial, nil)

	t.Logf("initial_UL_transport: SMF_requests=%d victim_bound=%t victim_uplink_count=%d outbound_NGAP=%d",
		forwarded.Load(), ue.GetRanUe(models.AccessType_3_GPP_ACCESS) != nil, ue.ULCount.Get(), len(conn.MsgList))
	assert.Zero(t, forwarded.Load(), "an initial UL NAS Transport must not reach SMF")
	assert.Nil(t, ue.GetRanUe(models.AccessType_3_GPP_ACCESS), "must not bind the registered CM-IDLE UE")
	assert.Equal(t, uint32(4), ue.ULCount.Get(), "rejected initial NAS must not change the victim's COUNT")
	require.Len(t, conn.MsgList, 1)
	release, err := ngapMessage.Parse(conn.MsgList[0])
	require.NoError(t, err)
	require.IsType(t, &ngapMessage.UEContextReleaseCommand{}, release)
}
