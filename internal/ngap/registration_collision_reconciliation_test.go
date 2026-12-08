package ngap

import (
	"bytes"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

// Start an actual initial registration on the stored subscriber, then send a
// second request on another connection. No GMM state is forced to ContextSetup.
func TestAuthenticatedInitialRegistrationCollision(t *testing.T) {
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	const access = models.AccessType_3_GPP_ACCESS
	for _, scenario := range []struct {
		name         string
		beforeAccept bool
		identical    bool
		withoutTimer bool
		control      string
	}{
		{name: "different request before accept", beforeAccept: true},
		{name: "identical request before accept", beforeAccept: true, identical: true},
		{name: "different request after accept"},
		{name: "identical request after accept", identical: true},
		{name: "identical request before accept without timer", beforeAccept: true, identical: true, withoutTimer: true},
		{name: "identical request after accept without timer", identical: true, withoutTimer: true},
		{name: "failed authentication", control: "authentication"},
		{name: "invalid security mode MAC", control: "MAC"},
		{name: "different authenticated SUPI", control: "SUPI"},
		{name: "N2 handover remains protected", control: "handover"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			peers := newCorePeers(t, victimSupi)
			self := amf_context.GetSelf()
			NewAmfContext(self)
			self.NrfUri = peers.URL
			timer := factory.TimerValue{Enable: !scenario.withoutTimer, ExpireTime: time.Hour, MaxRetryTimes: 4}
			self.T3550Cfg, self.T3570Cfg = timer, timer
			stored := registeredVictim(t, peers)
			stored.NetworkSlicingSubscriptionChanged = true
			if scenario.beforeAccept {
				stored.Pei = ""
			}
			request := unverifiedRegistrationRequest(ie.RegType_InitialReg, bindingSuci)
			request.Ngksi.Ksi = ie.NASKeyNA
			request.PDUSessStatus = nil
			completeSecurity := func(a *air, req *nas_message.RegReq, invalidMAC bool) {
				t.Helper()
				a.ueSec.UplinkCount.Set(0, 0)
				pdu := a.protected(&nas_message.SecModeComplete{
					NASMsgCntr: &ie.NASMsgCntr{Contents: plainNas(t, req)},
				}, nas_message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx)
				if invalidMAC {
					pdu[2] ^= 0xff
				}
				a.uplink(pdu)
			}
			older := newAir(t, access)
			older.initialUEMessage(plainNas(t, request), "", false)
			firstProvisional := older.ranUe.GetAmfUe()
			t.Cleanup(firstProvisional.Remove)
			older.authenticate(akaResStar)
			completeSecurity(older, request, false)
			require.Same(t, stored, older.ranUe.GetAmfUe())
			require.True(t, stored.State[access].Is(amf_context.ContextSetup))
			_, firstMessages := older.sent()
			require.Len(t, firstMessages, 1)
			if scenario.beforeAccept {
				require.IsType(t, &nas_message.IdReq{}, firstMessages[0])
				require.Equal(t, ie.IdType_5GS_IMEI, stored.RequestIdentityType)
			} else {
				require.IsType(t, &nas_message.RegAccept{}, firstMessages[0])
				require.NotNil(t, firstMessages[0].(*nas_message.RegAccept).NwSlicingInd)
			}
			originalGuti, originalKeys := stored.GetGuti(), stored.KnasInt
			initialRequests := len(peers.beyondAuthentication())
			oldT3550, oldT3570 := stored.T3550, stored.T3570

			nextRequest := unverifiedRegistrationRequest(ie.RegType_InitialReg, bindingSuci)
			nextRequest.Ngksi.Ksi = ie.NASKeyNA
			nextRequest.PDUSessStatus = nil
			if !scenario.identical {
				nextRequest.RegType5GS.FOR_Pending = true
			}
			if scenario.control == "handover" {
				stored.SetOnGoing(access, &amf_context.OnGoing{Procedure: amf_context.OnGoingProcedureN2Handover})
			}
			if scenario.control == "SUPI" {
				peers.supi = otherSupi
			}
			newer := newAir(t, access)
			newer.initialUEMessage(plainNas(t, nextRequest), "", false)
			provisional := newer.ranUe.GetAmfUe()
			t.Cleanup(provisional.Remove)
			require.NotSame(t, stored, provisional)
			assertUnchanged := func() {
				t.Helper()
				require.Same(t, older.ranUe, stored.GetRanUe(access))
				require.Equal(t, originalGuti, stored.GetGuti())
				require.Equal(t, originalKeys, stored.KnasInt)
				require.Same(t, oldT3550, stored.T3550)
				require.Same(t, oldT3570, stored.T3570)
				require.True(t, stored.State[access].Is(amf_context.ContextSetup))
				_, messages := older.sent()
				require.Empty(t, messages)
			}
			assertUnchanged()
			response := akaResStar
			if scenario.control == "authentication" {
				response = bytes.Repeat([]byte{0xff}, 16)
			}
			newer.authenticate(response)
			assertUnchanged()
			if scenario.control == "authentication" {
				return
			}
			completeSecurity(newer, nextRequest, scenario.control == "MAC")
			if scenario.control != "" {
				assertUnchanged()
				if scenario.control == "handover" {
					_, messages := newer.sent()
					require.Len(t, messages, 1)
					rejected, ok := messages[0].(*nas_message.RegRej)
					require.True(t, ok)
					require.Equal(t, ie.Cause5GMM_Congestion, rejected.Cause5GMM.Value)
				}
				return
			}

			require.Same(t, stored, newer.ranUe.GetAmfUe(), "authenticated collision must resume on the stored context")
			require.True(t, provisional.State[access].Is(amf_context.Deregistered))
			require.Nil(t, older.ranUe.GetAmfUe())
			procedures, oldMessages := older.sent()
			require.Equal(t, []string{sentRelease}, procedures)
			require.Empty(t, oldMessages)
			_, messages := newer.sent()
			require.Len(t, messages, 1)
			if scenario.beforeAccept {
				require.IsType(t, &nas_message.IdReq{}, messages[0])
				require.Equal(t, initialRequests, len(peers.beyondAuthentication()))
				imei := mobileIdentity5GSFromBytes([]byte{0x4b, 0x73, 0x80, 0x61, 0x21, 0x85, 0x16, 0x15})
				newer.uplink(newer.protected(&nas_message.IdRsp{MobileId: &imei},
					nas_message.SecHdrTypeIntegrityProtectedAndCiphered))
				_, messages = newer.sent()
				require.Len(t, messages, 1)
			} else if scenario.identical {
				require.Equal(t, firstMessages[0], messages[0], "duplicate request must preserve all Accept IEs")
				require.Equal(t, originalGuti, stored.GetGuti(), "resending Accept must keep its GUTI")
				require.Equal(t, initialRequests, len(peers.beyondAuthentication()),
					"duplicate request must not rerun registration")
			}
			require.IsType(t, &nas_message.RegAccept{}, messages[0])
			require.Equal(t, !scenario.withoutTimer, stored.HasT3550())
			newer.uplink(newer.protected(&nas_message.RegComplete{}, nas_message.SecHdrTypeIntegrityProtectedAndCiphered))
			require.True(t, stored.State[access].Is(amf_context.Registered))
			require.False(t, stored.HasT3550())
			dispatchMain(older.ran, &ngapMessage.UEContextReleaseComplete{
				AMFUENGAPID: &ngapType.AMFUENGAPID{Value: older.ranUe.AmfUeNgapId},
				RANUENGAPID: &ngapType.RANUENGAPID{Value: older.ranUe.RanUeNgapId},
			}, nil)
			require.Nil(t, self.RanUeFindByAmfUeNgapID(older.ranUe.AmfUeNgapId))
			found, exists := self.AmfUeFindBySupi(victimSupi)
			require.True(t, exists)
			require.Same(t, stored, found)
			require.Same(t, newer.ranUe, stored.GetRanUe(access))
		})
	}
}

// Hold the earlier registration inside PCF Create or its failed-registration
// UECM cleanup, on both the direct and reconciled entry paths.
func TestRegistrationCollisionWaitsForExecutingRegistrationWithoutHoldingUeLock(t *testing.T) {
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	const access = models.AccessType_3_GPP_ACCESS
	for _, scenario := range []struct {
		name   string
		direct bool
		fail   bool
	}{
		{name: "direct", direct: true},
		{name: "reconciled"},
		{name: "direct failure", direct: true, fail: true},
		{name: "reconciled failure", fail: true},
	} {
		for _, identical := range []bool{true, false} {
			if scenario.fail && identical {
				continue // The valid new request differs from the rejected request.
			}
			name := scenario.name
			if identical {
				name += "/identical"
			} else {
				name += "/different"
			}
			t.Run(name, func(t *testing.T) {
				peers := newCorePeers(t, victimSupi)
				self := amf_context.GetSelf()
				NewAmfContext(self)
				self.NrfUri = peers.URL
				self.T3550Cfg = factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4}
				stored := registeredVictim(t, peers)
				entered, release := make(chan struct{}), make(chan struct{})
				var unblock sync.Once
				var creates atomic.Int32
				peers.beforePolicyCreate = func() {
					if creates.Add(1) == 1 && !scenario.fail {
						close(entered)
						<-release
					}
				}
				if scenario.fail {
					stored.UeCmRegistered[access] = true
					stored.NudmUECMUri = peers.URL
					peers.beforeUECMDeregistration = func() {
						close(entered)
						<-release
					}
				}
				oldDone, newDone := make(chan struct{}), make(chan struct{})
				// Always release HTTP and join the workers before removing their contexts.
				var oldStarted, newStarted bool
				t.Cleanup(func() {
					unblock.Do(func() { close(release) })
					if oldStarted {
						select {
						case <-oldDone:
						case <-time.After(5 * time.Second):
							t.Error("earlier registration did not finish")
						}
					}
					if newStarted {
						select {
						case <-newDone:
						case <-time.After(5 * time.Second):
							t.Error("new registration did not finish")
						}
					}
				})
				request := unverifiedRegistrationRequest(ie.RegType_InitialReg, bindingSuci)
				request.PDUSessStatus = nil
				if scenario.fail {
					request.Capability5GMM = nil // Rejected after successful authentication and SMC.
				}
				older := newAir(t, access)
				if scenario.direct {
					request.MobileId5GS = &bindingGuti
					// The UE holds the binding security context, and an initial registration that passes
					// the integrity check keeps it: the AMF protects the AUTHENTICATION REQUEST with it.
					older.ueSec = bindingUESecurity()
					older.initialUEMessage(bindingNas(t, request, "valid"), bindingFiveGSTmsi, false)
					// TS 24.501 4.4.4.1: the secure exchange is established, so the first downlink of the
					// new authentication is protected rather than sent in plain NAS.
					firstDownlink := firstDownlinkNAS(t, older.conn.MsgList)
					require.NotNil(t, firstDownlink, "no downlink NAS before the security mode command")
					require.NotEqual(t, nas_message.SecHdrTypePlainNas, nas_message.GetSecHdrType(firstDownlink),
						"the authentication request of a secured initial registration is protected")
					require.Same(t, stored, older.ranUe.GetAmfUe())
					require.Nil(t, stored.AuthenticatingFor)
				} else {
					older.initialUEMessage(plainNas(t, request), "", false)
				}
				older.authenticate(akaResStar)
				complete := func(a *air, req *nas_message.RegReq) []byte {
					a.ueSec.UplinkCount.Set(0, 0)
					return a.protected(&nas_message.SecModeComplete{
						NASMsgCntr: &ie.NASMsgCntr{Contents: plainNas(t, req)},
					}, nas_message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx)
				}
				oldPdu := complete(older, request)
				oldStarted = true
				go func() { defer close(oldDone); older.uplink(oldPdu) }()
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("earlier registration did not reach the blocked NF call")
				}

				// NF I/O must leave the general UE lock available, on both entry paths.
				lockDone := make(chan struct{})
				go func() {
					stored.Lock.Lock()
					defer stored.Lock.Unlock()
					close(lockDone)
				}()
				select {
				case <-lockDone:
				case <-time.After(time.Second):
					t.Fatal("NF call holds the general UE lock")
				}
				next := unverifiedRegistrationRequest(ie.RegType_InitialReg, bindingSuci)
				if scenario.direct {
					next.MobileId5GS = &bindingGuti
				}
				next.PDUSessStatus = nil
				next.RegType5GS.FOR_Pending = !identical
				newer := newAir(t, access)
				newer.initialUEMessage(plainNas(t, next), "", false)
				newer.authenticate(akaResStar)
				newPdu := complete(newer, next)
				newStarted = true
				go func() { defer close(newDone); newer.uplink(newPdu) }()
				select {
				case <-newDone:
					t.Fatal("new registration overtook the blocked earlier registration")
				case <-time.After(50 * time.Millisecond):
				}
				if scenario.fail {
					require.Zero(t, creates.Load(), "new registration must wait for failure cleanup")
				} else {
					require.EqualValues(t, 1, creates.Load())
				}
				// Waiting for registration execution must also leave Lock available.
				require.True(t, stored.Lock.TryLock())
				stored.Lock.Unlock()
				unblock.Do(func() { close(release) })
				select {
				case <-oldDone:
				case <-time.After(5 * time.Second):
					t.Fatal("earlier registration did not finish")
				}
				select {
				case <-newDone:
				case <-time.After(5 * time.Second):
					t.Fatal("new registration did not resume")
				}
				_, oldMessages := older.sent()
				_, newMessages := newer.sent()
				require.Len(t, oldMessages, 1, "earlier response must be sent before replacing the connection")
				require.Len(t, newMessages, 1, "new connection must receive exactly one Accept")
				newAccept, ok := newMessages[0].(*nas_message.RegAccept)
				require.True(t, ok)
				if scenario.fail {
					reject, rejectOK := oldMessages[0].(*nas_message.RegRej)
					require.True(t, rejectOK)
					require.Equal(t, ie.Cause5GMM_ProtError, reject.Cause5GMM.Value)
					require.EqualValues(t, 1, creates.Load(), "only the valid new registration creates a policy")
				} else if identical {
					oldAccept := oldMessages[0].(*nas_message.RegAccept)
					require.EqualValues(t, 1, creates.Load())
					require.Equal(t, oldAccept.GUTI5G.GUTIStr(), newAccept.GUTI5G.GUTIStr())
				} else {
					oldAccept := oldMessages[0].(*nas_message.RegAccept)
					require.EqualValues(t, 2, creates.Load())
					require.NotEqual(t, oldAccept.GUTI5G.GUTIStr(), newAccept.GUTI5G.GUTIStr())
				}
				require.Same(t, stored, newer.ranUe.GetAmfUe())
				newer.uplink(newer.protected(&nas_message.RegComplete{}, nas_message.SecHdrTypeIntegrityProtectedAndCiphered))
				require.True(t, stored.State[access].Is(amf_context.Registered))
			})
		}
	}
}

// firstDownlinkNAS is the NAS PDU of the first downlink NAS message in msgs.
func firstDownlinkNAS(t *testing.T, msgs [][]byte) []byte {
	t.Helper()
	for _, raw := range msgs {
		decoded, err := ngapMessage.Parse(raw)
		require.NoError(t, err)
		if m, ok := decoded.(*ngapMessage.DownlinkNASTransport); ok && m.NASPDU != nil {
			return m.NASPDU.Value
		}
	}
	return nil
}
