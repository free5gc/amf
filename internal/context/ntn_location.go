package context

import (
	"encoding/hex"
	"strings"

	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/openapi/models"
)

// NTNBroadcastTais returns the TAIs the RAN reports the NR-NTN cell broadcasts (TS 23.501 clause 5.4.11.7).
func (ranUe *RanUe) NTNBroadcastTais() []models.Tai {
	ranUe.locationMu.Lock()
	defer ranUe.locationMu.Unlock()
	info := ranUe.NRNTNTAIInformation
	if info == nil || info.TACListInNRNTN == nil {
		return nil
	}
	plmn := plmnIdentityToModels(info.ServingPLMN)
	if plmn == nil {
		return nil
	}
	tais := make([]models.Tai, 0, len(info.TACListInNRNTN.List))
	for i := range info.TACListInNRNTN.List {
		tais = append(tais, ntnTai(plmn, &info.TACListInNRNTN.List[i]))
	}
	return tais
}

// NTNUeLocationTai returns the TAI where the UE is geographically located, as the RAN derived it, or nil.
func (ranUe *RanUe) NTNUeLocationTai() *models.Tai {
	ranUe.locationMu.Lock()
	defer ranUe.locationMu.Unlock()
	info := ranUe.NRNTNTAIInformation
	if info == nil || info.UELocationDerivedTACInNRNTN == nil {
		return nil
	}
	plmn := plmnIdentityToModels(info.ServingPLMN)
	if plmn == nil {
		return nil
	}
	tai := ntnTai(plmn, info.UELocationDerivedTACInNRNTN)
	return &tai
}

func ntnTai(plmn *models.PlmnId, tac *ie.TAC) models.Tai {
	return models.Tai{PlmnId: plmn, Tac: hex.EncodeToString(tac.Value)}
}

// PlmnNotAllowedAtUeLocation reports whether the PLMN of tai is configured as not allowed to operate in its TAC.
func (context *AMFContext) PlmnNotAllowedAtUeLocation(tai *models.Tai) bool {
	if tai == nil || tai.PlmnId == nil {
		return false
	}
	for _, notAllowed := range context.NtnNotAllowedLocations {
		if notAllowed.PlmnId != nil && *notAllowed.PlmnId == *tai.PlmnId && strings.EqualFold(notAllowed.Tac, tai.Tac) {
			return true
		}
	}
	return false
}
