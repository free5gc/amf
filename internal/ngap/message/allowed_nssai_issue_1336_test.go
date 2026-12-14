package message

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	ngapConvert "github.com/free5gc/amf/internal/ngap/convert"
	"github.com/free5gc/amf/pkg/factory"
	ngapIE "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

func issue1336Builders() map[string]func(*context.RanUe) ([]byte, error) {
	return map[string]func(*context.RanUe) ([]byte, error){
		"handover": func(ue *context.RanUe) ([]byte, error) {
			return BuildHandoverRequest(ue, goldenCause(), goldenHandoverSetupList(),
				ngapIE.SourceToTargetTransparentContainer{Value: []byte{1}}, false)
		},
		"path_switch": func(ue *context.RanUe) ([]byte, error) {
			return BuildPathSwitchRequestAcknowledge(ue, goldenSwitchedList(),
				ngapIE.PDUSessionResourceReleasedListPSAck{}, false, nil, nil, nil)
		},
	}
}

func issue1336Setup(t *testing.T) *context.RanUe {
	t.Helper()
	self := context.GetSelf()
	oldName, oldCapacity, oldIP := self.Name, self.RelativeCapacity, self.RegisterIPv4
	oldGuami, oldPlmn, oldTai := self.ServedGuamiList, self.PlmnSupportList, self.SupportTaiLists
	oldConfig := factory.AmfConfig
	t.Cleanup(func() {
		self.Name, self.RelativeCapacity, self.RegisterIPv4 = oldName, oldCapacity, oldIP
		self.ServedGuamiList, self.PlmnSupportList, self.SupportTaiLists = oldGuami, oldPlmn, oldTai
		factory.AmfConfig = oldConfig
	})
	factory.AmfConfig = &factory.Config{}
	configureGoldenAMFContext()
	ue := newGoldenRanUE()
	ue.GetAmfUe().NH = make([]byte, 32)
	return ue
}

func issue1336Allowed(t *testing.T, payload []byte) []models.Snssai {
	t.Helper()
	decoded := decodeMessage(t, payload)
	var allowed *ngapIE.AllowedNSSAI
	switch msg := decoded.(type) {
	case *ngapMessage.HandoverRequest:
		allowed = msg.AllowedNSSAI
	case *ngapMessage.PathSwitchRequestAcknowledge:
		allowed = msg.AllowedNSSAI
	default:
		t.Fatalf("unexpected message type %T", decoded)
	}
	require.NotNil(t, allowed)
	result := make([]models.Snssai, 0, len(allowed.List))
	for _, item := range allowed.List {
		require.NotNil(t, item.SNSSAI)
		result = append(result, ngapConvert.SNssaiToModels(*item.SNSSAI))
	}
	return result
}

func issue1336List(snssais ...models.Snssai) []models.Nssf_NSSel_AllowedSnssai {
	result := make([]models.Nssf_NSSel_AllowedSnssai, 0, len(snssais))
	for _, snssai := range snssais {
		result = append(result, models.Nssf_NSSel_AllowedSnssai{AllowedSnssai: &snssai})
	}
	return result
}

func TestIssue1336AllowedNSSAI(t *testing.T) {
	ue := issue1336Setup(t)
	a := models.Snssai{Sst: 1, Sd: "010203"}
	b := models.Snssai{Sst: 2, Sd: "040506"}
	c := models.Snssai{Sst: 3, Sd: "070809"}
	ue.GetAmfUe().AllowedNssai[models.AccessType_3_GPP_ACCESS] = issue1336List(a)
	ue.GetAmfUe().AllowedNssai[models.AccessType_NON_3_GPP_ACCESS] = issue1336List(c)
	plmns := []factory.PlmnSupportItem{
		{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, SNssaiList: []models.Snssai{a, b}},
		{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "94"}, SNssaiList: []models.Snssai{c}},
	}
	for name, build := range issue1336Builders() {
		t.Run(name, func(t *testing.T) {
			for _, reverse := range []bool{false, true} {
				context.GetSelf().PlmnSupportList = append([]factory.PlmnSupportItem(nil), plmns...)
				if reverse {
					list := context.GetSelf().PlmnSupportList
					list[0], list[1] = list[1], list[0]
				}
				for _, tc := range []struct {
					access models.AccessType
					want   models.Snssai
				}{{models.AccessType_3_GPP_ACCESS, a}, {models.AccessType_NON_3_GPP_ACCESS, c}} {
					t.Run(fmt.Sprintf("reverse_%t_%s", reverse, tc.access), func(t *testing.T) {
						ue.Ran.AnType = tc.access
						payload, err := build(ue)
						require.NoError(t, err)
						require.Equal(t, []models.Snssai{tc.want}, issue1336Allowed(t, payload))
					})
				}
			}
		})
	}
}

func TestIssue1336AllowedNSSAIBoundaries(t *testing.T) {
	ue := issue1336Setup(t)
	amfUe := ue.GetAmfUe()
	access := models.AccessType_3_GPP_ACCESS
	a := models.Snssai{Sst: 1, Sd: "010203"}
	for name, build := range issue1336Builders() {
		t.Run(name, func(t *testing.T) {
			t.Run("nil_ran_ue", func(t *testing.T) { _, err := build(nil); require.Error(t, err) })
			t.Run("nil_amf_ue", func(t *testing.T) {
				orphan := &context.RanUe{Ran: ue.Ran}
				_, err := build(orphan)
				require.Error(t, err)
			})
			t.Run("nil_ran", func(t *testing.T) {
				ran := ue.Ran
				ue.Ran = nil
				defer func() { ue.Ran = ran }()
				_, err := build(ue)
				require.Error(t, err)
			})
			for _, tc := range []struct {
				name string
				list map[models.AccessType][]models.Nssf_NSSel_AllowedSnssai
			}{
				{"nil_map", nil},
				{"missing_key", map[models.AccessType][]models.Nssf_NSSel_AllowedSnssai{}},
				{"empty", map[models.AccessType][]models.Nssf_NSSel_AllowedSnssai{access: {}}},
				{"nil_items", map[models.AccessType][]models.Nssf_NSSel_AllowedSnssai{access: {{}}}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					amfUe.AllowedNssai = tc.list
					payload, err := build(ue)
					require.Error(t, err)
					require.Empty(t, payload)
				})
			}
			for _, count := range []int{1, 8, 9} {
				t.Run(fmt.Sprintf("items_%d", count), func(t *testing.T) {
					values := make([]models.Snssai, count)
					for i := range values {
						values[i] = models.Snssai{Sst: int32(i + 1), Sd: "010203"}
					}
					amfUe.AllowedNssai = map[models.AccessType][]models.Nssf_NSSel_AllowedSnssai{access: issue1336List(values...)}
					payload, err := build(ue)
					if count > 8 {
						require.Error(t, err)
						return
					}
					require.NoError(t, err)
					require.Equal(t, values, issue1336Allowed(t, payload))
				})
			}
			t.Run("mixed_nil_items", func(t *testing.T) {
				amfUe.AllowedNssai = map[models.AccessType][]models.Nssf_NSSel_AllowedSnssai{
					access: append([]models.Nssf_NSSel_AllowedSnssai{{}}, issue1336List(a)...),
				}
				payload, err := build(ue)
				require.NoError(t, err)
				require.Equal(t, []models.Snssai{a}, issue1336Allowed(t, payload))
			})
		})
	}
}
