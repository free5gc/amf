package context

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mohae/deepcopy"
	"github.com/sirupsen/logrus"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/openapi/models"
)

type RelAction int

const (
	// RanUeNgapIdUnspecified marks a RanUe that the AMF has not given a
	// RAN-UE-NGAP-ID yet, e.g. a handover target created before the
	// HANDOVER REQUEST ACKNOWLEDGE. 0xffffffff is also a legal RAN-UE-NGAP-ID
	// (TS 38.413 §9.3.3.2), so it cannot be told apart from a received one by
	// value; RanUeNgapIdAssigned says which one it is.
	RanUeNgapIdUnspecified int64 = 0xffffffff
)

const (
	UeContextN2NormalRelease RelAction = iota
	UeContextReleaseHandover
	UeContextReleaseUeContext
)

type RanUe struct {
	// removeMu serializes cleanup by concurrent Remove calls on this instance,
	// including retired sends and NGAP identity changes. Order S -> R; never
	// acquire S while holding R or a UE gate on the retired release path.
	removeMu       sync.Mutex
	removed        atomic.Bool // terminal; published after cleanup
	retired        atomic.Pointer[RetiredRanUe]
	retiredOutcome RetiredReleaseOutcome // under removeMu (S)

	/* UE identity*/
	RanUeNgapId         int64
	RanUeNgapIdAssigned bool // RanUeNgapId is a RAN-UE-NGAP-ID, not the placeholder
	AmfUeNgapId         int64

	/* HandOver Info*/
	HandOverType        ie.HandoverType
	HandOverStartTime   time.Time
	SuccessPduSessionId []int32
	SourceUe            *RanUe
	TargetUe            *RanUe
	// HandoverCommandSent is set on an N2 handover target once the AMF has sent
	// the HANDOVER COMMAND for it to the source. Only then may the target
	// report the UE's arrival with HANDOVER NOTIFY.
	HandoverCommandSent bool

	/* UserLocation*/
	Tai      models.Tai
	Location models.UserLocation
	// locationMu orders UpdateLocation and SetLocation with LocationCopy, which other goroutines call.
	locationMu sync.Mutex
	/* context about udm */
	SupportVoPSn3gpp  bool
	SupportVoPS       bool
	SupportedFeatures string
	LastActTime       *time.Time

	/* Related Context*/
	// amfUe is published with an atomic pointer because the NGAP worker that
	// owns the RanUe and a GMM/SBI procedure on another goroutine read it,
	// while DetachAmfUe clears it during release.  GetAmfUe/SetAmfUe also give
	// the AmfUe initialization a happens-before edge to those readers.
	amfUe        atomic.Pointer[AmfUe]
	Ran          *AmfRan
	holdingAmfUe atomic.Pointer[AmfUe] // The AmfUe that is already exist (CM-Idle, Re-Registration)

	/* Routing ID */
	RoutingID string
	/* Trace Recording Session Reference */
	Trsr string
	/* Ue Context Release Action */
	ReleaseAction RelAction
	/* context used for AMF Re-allocation procedure */
	OldAmfName            string
	InitialUEMessage      []byte
	RRCEstablishmentCause string // Received from initial ue message; pattern: ^[0-9a-fA-F]+$
	UeContextRequest      bool   // Receive UEContextRequest IE from RAN

	/* send initial context setup request or not*/
	InitialContextSetup bool

	/* an N2 release was requested with a UE Context Release Command and the
	   UE Context Release Complete is still outstanding */
	ReleasePending atomic.Bool

	/* number of Initial Context Setup Requests sent on this connection whose
	   Response or Failure has not been received yet */
	InitialContextSetupPending atomic.Int32

	/* logger */
	Log *logrus.Entry
}

// GetAmfUe returns the AmfUe currently attached to the RanUe, or nil.
func (ranUe *RanUe) GetAmfUe() *AmfUe {
	if ranUe == nil {
		return nil
	}
	return ranUe.amfUe.Load()
}

// SetAmfUe publishes the AmfUe attached to the RanUe.
func (ranUe *RanUe) SetAmfUe(amfUe *AmfUe) {
	if ranUe == nil || (amfUe != nil && !ranUe.CanAttach()) {
		return
	}
	ranUe.amfUe.Store(amfUe)
}

// GetHoldingAmfUe returns the AmfUe this RanUe is re-registering, or nil.
func (ranUe *RanUe) GetHoldingAmfUe() *AmfUe {
	if ranUe == nil {
		return nil
	}
	return ranUe.holdingAmfUe.Load()
}

// SetHoldingAmfUe publishes the AmfUe this RanUe is re-registering.
func (ranUe *RanUe) SetHoldingAmfUe(amfUe *AmfUe) {
	if ranUe == nil {
		return
	}
	ranUe.holdingAmfUe.Store(amfUe)
}

// ClearHoldingAmfUe clears the re-registration link.
func (ranUe *RanUe) ClearHoldingAmfUe() {
	ranUe.SetHoldingAmfUe(nil)
}

// Remove performs terminal local cleanup once per RanUe; concurrent Remove
// callers wait for that cleanup and any retired Write lease. Callers must not
// hold R. Retired callers must hold no G/L/T either. Legacy handover peer
// mutations retain their existing serialization contract.
func (ranUe *RanUe) Remove() error {
	if ranUe == nil {
		return fmt.Errorf("RanUe not found in RemoveRanUe")
	}
	ranUe.removeMu.Lock()
	defer ranUe.removeMu.Unlock()
	return ranUe.removeLocked()
}

// removeLocked requires the lifetime lease (removeMu). Never acquire it under R.
func (ranUe *RanUe) removeLocked() error {
	if ranUe.removed.Load() {
		return nil
	}
	if ticket := ranUe.retired.Load(); ticket != nil {
		ticket.owner.RanUeMu.RLock()
		valid := ticket.ready.Load() && ticket.matches(ranUe) && ranUe.GetAmfUe() == nil
		ticket.owner.RanUeMu.RUnlock()
		if !valid {
			return fmt.Errorf("retired Remove ownership mismatch")
		}
	}
	ran := ranUe.Ran
	if ran == nil {
		return fmt.Errorf("RanUe not found in Ran")
	}
	if amfUe := ranUe.GetAmfUe(); amfUe != nil {
		amfUe.DetachRanUe(ran.AnType, ranUe)
		ranUe.DetachAmfUe()
	}
	// A removed RanUe is no longer the source or the target of an N2 handover:
	// clear the link so that the peer RanUe does not keep a pointer to it.
	DetachSourceUeTargetUe(ranUe)

	// Delete the entry only if it is this RanUe: the handover-target
	// placeholder is not in the list, and its RanUeNgapId may be the key of a
	// connection whose RAN-UE-NGAP-ID is 0xffffffff.
	ran.RanUeList.CompareAndDelete(ranUe.RanUeNgapId, ranUe)

	self := GetSelf()
	// Only the owner removed from the global pool may release its ID. A late
	// Remove must not delete or free an ID already owned by a replacement.
	if self.RanUePool.CompareAndDelete(ranUe.AmfUeNgapId, ranUe) {
		amfUeNGAPIDGenerator.FreeID(ranUe.AmfUeNgapId)
	}
	ranUe.ReleasePending.Store(false)
	ranUe.retiredOutcome.Pending = false
	if ranUe.IsRetired() && !ranUe.retiredOutcome.Complete {
		ranUe.retiredOutcome.LocalRelease = true
	}
	ranUe.removed.Store(true)
	return nil
}

// TakeInitialContextSetupPending consumes one outstanding Initial Context
// Setup Request and reports whether there was one.
func (ranUe *RanUe) TakeInitialContextSetupPending() bool {
	for {
		pending := ranUe.InitialContextSetupPending.Load()
		if pending <= 0 {
			return false
		}
		if ranUe.InitialContextSetupPending.CompareAndSwap(pending, pending-1) {
			return true
		}
	}
}

// DetachAmfUe clears the AmfUe link.  A reader on another goroutine that
// takes one GetAmfUe snapshot sees either the old AmfUe or nil.
// DetachAmfUeIf clears only the expected reverse association. It is not a
// send/remove lease and does not grant ownership of a new RanUe lifetime.
func (ranUe *RanUe) DetachAmfUeIf(expected *AmfUe) bool {
	return ranUe != nil && expected != nil && ranUe.amfUe.CompareAndSwap(expected, nil)
}

func (ranUe *RanUe) DetachAmfUe() {
	ranUe.SetAmfUe(nil)
}

func (ranUe *RanUe) SwitchToRan(newRan *AmfRan, ranUeNgapId int64) error {
	if ranUe == nil {
		return fmt.Errorf("ranUe is nil")
	}

	if newRan == nil {
		return fmt.Errorf("newRan is nil")
	}

	ranUe.removeMu.Lock()
	defer ranUe.removeMu.Unlock()
	owner := ranUe.GetAmfUe()
	if owner != nil {
		owner.RanUeMu.Lock()
		defer owner.RanUeMu.Unlock()
	}
	if !ranUe.CanAttach() {
		return fmt.Errorf("retired or removed RanUe")
	}
	oldRan := ranUe.Ran

	// remove ranUe from oldRan (only its own entry, as in Remove)
	oldRan.RanUeList.CompareAndDelete(ranUe.RanUeNgapId, ranUe)

	// add ranUe to newRan
	newRan.RanUeList.Store(ranUeNgapId, ranUe)

	// switch to newRan
	ranUe.Ran = newRan
	ranUe.RanUeNgapId = ranUeNgapId
	ranUe.RanUeNgapIdAssigned = true

	// update log information
	ranUe.UpdateLogFields()

	logger.CtxLog.Infof("RanUe[RanUeNgapID: %d] Switch to new Ran[Name: %s]", ranUe.RanUeNgapId, ranUe.Ran.Name)
	return nil
}

func (ranUe *RanUe) UpdateLogFields() {
	if ranUe.Ran != nil && ranUe.Ran.Conn != nil {
		addr := ranUe.Ran.Conn.RemoteAddr()
		if addr != nil {
			ranUe.Log = ranUe.Log.WithField(logger.FieldRanAddr, addr.String())
		} else {
			ranUe.Log = ranUe.Log.WithField(logger.FieldRanAddr, "(nil)")
		}

		anTypeStr := ""
		switch ranUe.Ran.AnType {
		case models.AccessType_3_GPP_ACCESS:
			anTypeStr = "3GPP"
		case models.AccessType_NON_3_GPP_ACCESS:
			anTypeStr = "Non3GPP"
		}
		ranUe.Log = ranUe.Log.WithField(logger.FieldAmfUeNgapID,
			fmt.Sprintf("RU:%d,AU:%d(%s)", ranUe.RanUeNgapId, ranUe.AmfUeNgapId, anTypeStr))
	} else {
		ranUe.Log = ranUe.Log.WithField(logger.FieldRanAddr, "no ran conn")
		ranUe.Log = ranUe.Log.WithField(logger.FieldAmfUeNgapID, "RU:,AU:")
	}
}

// SetLocation sets the location of the UE at this N2 connection.
func (ranUe *RanUe) SetLocation(location models.UserLocation) {
	ranUe.locationMu.Lock()
	defer ranUe.locationMu.Unlock()
	ranUe.Location = location
}

// LocationCopy returns a copy of the location of the UE at this N2 connection.
func (ranUe *RanUe) LocationCopy() models.UserLocation {
	ranUe.locationMu.Lock()
	defer ranUe.locationMu.Unlock()
	return deepcopy.Copy(ranUe.Location).(models.UserLocation)
}

func (ranUe *RanUe) UpdateLocation(userLocationInformation *ie.UserLocationInformation) {
	if userLocationInformation == nil {
		return
	}
	ranUe.locationMu.Lock()
	defer ranUe.locationMu.Unlock()

	switch location := userLocationInformation.Choice.(type) {
	case *ie.UserLocationInformationEUTRA:
		ranUe.updateEutraLocation(location)
	case *ie.UserLocationInformationNR:
		ranUe.updateNRLocation(location)
	case *ie.UserLocationInformationN3IWF:
		ranUe.updateN3gaLocation(location.IPAddress, location.PortNumber)
	case *ie.ProtocolIESingleContainerUserLocationInformationExtIEs:
		extensions := location.UserLocationInformationExtIEs
		switch {
		case extensions.UserLocationInformationTNGF != nil:
			entry := extensions.UserLocationInformationTNGF
			ranUe.updateN3gaLocation(entry.IPAddress, entry.PortNumber)
		case extensions.UserLocationInformationTWIF != nil:
			entry := extensions.UserLocationInformationTWIF
			ranUe.updateN3gaLocation(entry.IPAddress, entry.PortNumber)
		case extensions.UserLocationInformationWAGF != nil:
			ranUe.Log.Debug("W-AGF user location is not mapped to an N3GA location")
		}
	default:
		ranUe.Log.Warnf("Unsupported user location choice %T", userLocationInformation.Choice)
	}
}

func (ranUe *RanUe) updateEutraLocation(location *ie.UserLocationInformationEUTRA) {
	if location == nil || location.TAI == nil || location.EUTRACGI == nil {
		return
	}
	if ranUe.Location.EutraLocation == nil {
		ranUe.Location.EutraLocation = new(models.EutraLocation)
	}

	tai := models.Tai{
		PlmnId: plmnIdentityToModels(location.TAI.PLMNIdentity),
	}
	if location.TAI.TAC != nil {
		tai.Tac = hex.EncodeToString(location.TAI.TAC.Value)
	}
	ranUe.Location.EutraLocation.Tai = &tai
	ranUe.Tai = tai

	ecgi := &models.Ecgi{PlmnId: plmnIdentityToModels(location.EUTRACGI.PLMNIdentity)}
	if location.EUTRACGI.EUTRACellIdentity != nil {
		ecgi.EutraCellId = bitStringToHex(location.EUTRACGI.EUTRACellIdentity.Value)
	}
	ranUe.Location.EutraLocation.Ecgi = ecgi
	ranUe.Location.EutraLocation.UeLocationTimestamp = locationTimestamp()
	if location.TimeStamp != nil {
		ranUe.Location.EutraLocation.AgeOfLocationInformation = timestampToInt32(location.TimeStamp)
	}
	ranUe.syncAmfUeLocation()
}

func (ranUe *RanUe) updateNRLocation(location *ie.UserLocationInformationNR) {
	if location == nil || location.TAI == nil || location.NRCGI == nil {
		return
	}
	if ranUe.Location.NrLocation == nil {
		ranUe.Location.NrLocation = new(models.NrLocation)
	}

	tai := models.Tai{
		PlmnId: plmnIdentityToModels(location.TAI.PLMNIdentity),
	}
	if location.TAI.TAC != nil {
		tai.Tac = hex.EncodeToString(location.TAI.TAC.Value)
	}
	ranUe.Location.NrLocation.Tai = &tai
	ranUe.Tai = tai

	ncgi := &models.Ncgi{PlmnId: plmnIdentityToModels(location.NRCGI.PLMNIdentity)}
	if location.NRCGI.NRCellIdentity != nil {
		ncgi.NrCellId = bitStringToHex(location.NRCGI.NRCellIdentity.Value)
	}
	ranUe.Location.NrLocation.Ncgi = ncgi
	ranUe.Location.NrLocation.UeLocationTimestamp = locationTimestamp()
	if location.TimeStamp != nil {
		ranUe.Location.NrLocation.AgeOfLocationInformation = timestampToInt32(location.TimeStamp)
	}
	ranUe.syncAmfUeLocation()
}

func (ranUe *RanUe) updateN3gaLocation(address *ie.TransportLayerAddress, port *ie.PortNumber) {
	if address == nil {
		return
	}
	if ranUe.Location.N3gaLocation == nil {
		ranUe.Location.N3gaLocation = new(models.N3gaLocation)
	}

	ranUe.Location.N3gaLocation.UeIpv4Addr, ranUe.Location.N3gaLocation.UeIpv6Addr = ipAddressToString(address)
	if port != nil && len(port.Value) == 2 {
		ranUe.Location.N3gaLocation.PortNumber = int32(binary.BigEndian.Uint16(port.Value))
	}
	amfSelf := GetSelf()
	if len(amfSelf.SupportTaiLists) == 0 {
		return
	}
	ranUe.Location.N3gaLocation.N3gppTai = &models.Tai{
		PlmnId: amfSelf.SupportTaiLists[0].PlmnId,
		Tac:    amfSelf.SupportTaiLists[0].Tac,
	}
	ranUe.Tai = deepcopy.Copy(*ranUe.Location.N3gaLocation.N3gppTai).(models.Tai)
	ranUe.syncAmfUeLocation()
}

func (ranUe *RanUe) syncAmfUeLocation() {
	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		return
	}
	if amfUe.Tai != ranUe.Tai {
		amfUe.LocationChanged = true
	}
	amfUe.Location = deepcopy.Copy(ranUe.Location).(models.UserLocation)
	amfUe.Tai = deepcopy.Copy(ranUe.Tai).(models.Tai)
}

func locationTimestamp() *time.Time {
	now := time.Now().UTC()
	return &now
}

func timestampToInt32(timestamp *ie.TimeStamp) int32 {
	if timestamp == nil || len(timestamp.Value) != 4 {
		return 0
	}
	return int32(binary.BigEndian.Uint32(timestamp.Value))
}

func ipAddressToString(address *ie.TransportLayerAddress) (ipv4, ipv6 string) {
	if address == nil {
		return "", ""
	}
	bytes := address.Value.Bytes
	switch address.Value.BitLength {
	case 32:
		if len(bytes) >= net.IPv4len {
			return net.IPv4(bytes[0], bytes[1], bytes[2], bytes[3]).String(), ""
		}
	case 128:
		if len(bytes) >= net.IPv6len {
			return "", net.IP(bytes[:net.IPv6len]).String()
		}
	case 160:
		if len(bytes) >= net.IPv4len+net.IPv6len {
			return net.IPv4(bytes[0], bytes[1], bytes[2], bytes[3]).String(),
				net.IP(bytes[net.IPv4len : net.IPv4len+net.IPv6len]).String()
		}
	}
	return "", ""
}
