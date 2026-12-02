package context

import (
	"testing"

	"github.com/free5gc/openapi/models"
)

// Each negative case contains only the nonmatching RAN, so failure on the
// old implementation does not depend on sync.Map iteration order.
func TestAmfRanFindByRanIDGlobalIdentity(t *testing.T) {
	newID := func(kind int) models.GlobalRanNodeId {
		id := models.GlobalRanNodeId{
			PlmnId: &models.PlmnId{Mcc: "001", Mnc: "01"},
		}
		switch kind {
		case RanPresentGNbId:
			id.GNbId = &models.GNbId{BitLength: 24, GNBValue: "000001"}
		case RanPresentNgeNbId:
			id.NgeNbId = "MacroNGeNB-00001"
		case RanPresentN3IwfId:
			id.N3IwfId = "0001"
		}
		return id
	}

	kinds := []struct {
		name string
		kind int
	}{
		{"gNB", RanPresentGNbId},
		{"ng-eNB", RanPresentNgeNbId},
		{"N3IWF", RanPresentN3IwfId},
	}
	for _, kind := range kinds {
		t.Run(kind.name, func(t *testing.T) {
			cases := []struct {
				name   string
				change func(stored, query *models.GlobalRanNodeId)
				want   bool
			}{
				{"exact_match", func(_, _ *models.GlobalRanNodeId) {}, true},
				{"different_MCC", func(_, q *models.GlobalRanNodeId) { q.PlmnId.Mcc = "002" }, false},
				{"different_MNC", func(_, q *models.GlobalRanNodeId) { q.PlmnId.Mnc = "02" }, false},
				{"two_vs_three_digit_MNC", func(_, q *models.GlobalRanNodeId) { q.PlmnId.Mnc = "001" }, false},
				{"missing_stored_PLMN", func(s, _ *models.GlobalRanNodeId) { s.PlmnId = nil }, false},
				{"missing_query_PLMN", func(_, q *models.GlobalRanNodeId) { q.PlmnId = nil }, false},
				{"both_PLMNs_missing", func(s, q *models.GlobalRanNodeId) {
					s.PlmnId, q.PlmnId = nil, nil
				}, false},
				{"different_node_ID", func(_, q *models.GlobalRanNodeId) {
					switch kind.kind {
					case RanPresentGNbId:
						q.GNbId.GNBValue = "000002"
					case RanPresentNgeNbId:
						q.NgeNbId = "MacroNGeNB-00002"
					case RanPresentN3IwfId:
						q.N3IwfId = "0002"
					}
				}, false},
				{"missing_query_node_ID", func(_, q *models.GlobalRanNodeId) {
					q.GNbId, q.NgeNbId, q.N3IwfId = nil, "", ""
				}, false},
			}
			if kind.kind == RanPresentGNbId {
				cases = append(cases, struct {
					name   string
					change func(stored, query *models.GlobalRanNodeId)
					want   bool
				}{"different_bit_length", func(s, q *models.GlobalRanNodeId) {
					// 22 and 24 bits can have the same six-digit hex representation.
					s.GNbId.GNBValue, q.GNbId.GNBValue = "000004", "000004"
					q.GNbId.BitLength = 22
				}, false})
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					stored, query := newID(kind.kind), newID(kind.kind)
					tc.change(&stored, &query)
					ctx := &AMFContext{}
					ran := &AmfRan{RanPresent: kind.kind, RanId: &stored}
					ctx.AmfRanPool.Store("candidate", ran)
					got, ok := ctx.AmfRanFindByRanID(query)
					if tc.want {
						if !ok || got != ran {
							t.Fatalf("got (%p, %v), want (%p, true)", got, ok, ran)
						}
					} else if ok || got != nil {
						t.Fatalf("got (%p, %v), want (nil, false)", got, ok)
					}
				})
			}

			t.Run("find_each_identity_in_shared_pool", func(t *testing.T) {
				ctx := &AMFContext{}
				var rans []*AmfRan
				for _, mnc := range []string{"01", "02", "001"} {
					id := newID(kind.kind)
					id.PlmnId.Mnc = mnc
					ran := &AmfRan{RanPresent: kind.kind, RanId: &id}
					ctx.AmfRanPool.Store(mnc, ran)
					rans = append(rans, ran)
				}
				ctx.AmfRanPool.Store("unset", &AmfRan{})
				for _, want := range rans {
					got, ok := ctx.AmfRanFindByRanID(*want.RanId)
					if !ok || got != want {
						t.Fatalf("MNC %s: got (%p, %v), want (%p, true)", want.RanId.PlmnId.Mnc, got, ok, want)
					}
				}
			})
		})
	}

	t.Run("empty_pool", func(t *testing.T) {
		ctx := &AMFContext{}
		if got, ok := ctx.AmfRanFindByRanID(newID(RanPresentGNbId)); ok || got != nil {
			t.Fatalf("got (%p, %v), want (nil, false)", got, ok)
		}
	})
}
