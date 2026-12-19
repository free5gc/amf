package message

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

// TS 24.501 5.6.3.2: the AMF sends the NOTIFICATION message and starts T3565;
// T3565 expiry only retransmits it.
func TestSendNotificationSendsImmediately(t *testing.T) {
	for _, enable := range []bool{true, false} {
		amfSelf := context.GetSelf()
		amfSelf.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
		amfSelf.T3565Cfg = factory.TimerValue{Enable: enable, ExpireTime: time.Hour, MaxRetryTimes: 4}

		conn := new(ngaptesting.SctpConnStub)
		ran := &context.AmfRan{AnType: models.AccessType_3_GPP_ACCESS, Conn: conn, Log: logger.NgapLog}
		ranUe := &context.RanUe{Ran: ran, RanUeNgapId: 1, AmfUeNgapId: 1, Log: logger.NgapLog}
		ue := amfSelf.NewAmfUe("")
		ue.AttachRanUe(ranUe)

		SendNotification(ranUe, []byte{0x7e, 0x00, 0x65})

		require.Len(t, conn.MsgList, 1, "T3565 enabled: %v", enable)
		if enable {
			require.NotNil(t, ue.T3565)
		}
		ue.Remove()
	}
}
