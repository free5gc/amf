package factory

import (
	"strings"
	"testing"

	"github.com/free5gc/openapi/models"
)

func TestNtnNotAllowedLocationListValidation(t *testing.T) {
	plmn := &models.PlmnId{Mcc: "208", Mnc: "93"}
	const tac = "00000a"
	for name, tc := range map[string]struct {
		tai   models.Tai
		valid bool
	}{
		"valid":       {models.Tai{PlmnId: plmn, Tac: tac}, true},
		"no PLMN":     {models.Tai{Tac: tac}, false},
		"bad MCC":     {models.Tai{PlmnId: &models.PlmnId{Mcc: "20", Mnc: "93"}, Tac: tac}, false},
		"short TAC":   {models.Tai{PlmnId: plmn, Tac: "0a"}, false},
		"non-hex TAC": {models.Tai{PlmnId: plmn, Tac: "00000g"}, false},
	} {
		c := &Configuration{NtnNotAllowedLocationList: []models.Tai{tc.tai}}
		// The empty configuration fails other checks; only this list's error is of interest.
		_, err := c.validate()
		rejected := err != nil && strings.Contains(err.Error(), "ntnNotAllowedLocationList")
		if rejected == tc.valid {
			t.Errorf("%s: rejected = %v, error = %v", name, rejected, err)
		}
	}
}
