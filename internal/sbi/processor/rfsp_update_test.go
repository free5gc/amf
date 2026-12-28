package processor

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

type rfspTestConn struct {
	net.Conn
	packets [][]byte
}

func (c *rfspTestConn) RemoteAddr() net.Addr { return &net.TCPAddr{} }

func (c *rfspTestConn) Write(p []byte) (int, error) {
	c.packets = append(c.packets, p)
	return len(p), nil
}

func TestUpdateRFSP(t *testing.T) {
	conn := &rfspTestConn{}
	access := models.AccessType_3_GPP_ACCESS
	ran := &context.AmfRan{AnType: access, Conn: conn, Log: logger.NgapLog}
	ue := &context.AmfUe{
		AmPolicyAssociation: &models.Pcf_AMPolCtrl_PolicyAssociation{Rfsp: 1},
		RanUe:               make(map[models.AccessType]*context.RanUe),
	}
	ue.Lock.Lock()
	defer ue.Lock.Unlock()

	// Idle: store the new index without sending NGAP.
	updateRFSP(ue, 2)
	require.Equal(t, int32(2), ue.AmPolicyAssociation.Rfsp)
	require.Empty(t, conn.packets)

	ue.RanUe[access] = &context.RanUe{Ran: ran, AmfUeNgapId: 1, RanUeNgapId: 2, Log: logger.NgapLog}
	ue.RanUe[access].SetAmfUe(ue)
	updateRFSP(ue, 0)
	require.Equal(t, int32(2), ue.AmPolicyAssociation.Rfsp)
	updateRFSP(ue, 2)
	require.Empty(t, conn.packets)

	updateRFSP(ue, 3)
	require.Equal(t, int32(3), ue.AmPolicyAssociation.Rfsp)
	require.Len(t, conn.packets, 1)
	decoded, err := message.Parse(conn.packets[0])
	require.NoError(t, err)
	req, ok := decoded.(*message.UEContextModificationRequest)
	require.True(t, ok)
	require.NotNil(t, req.IndexToRFSP)
	require.Equal(t, int64(3), req.IndexToRFSP.Value)
}
