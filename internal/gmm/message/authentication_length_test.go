package message

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func TestAuthenticationRequest5GAKALengths(t *testing.T) {
	for _, tc := range []struct {
		name             string
		randLen, autnLen int
		wantErr          string
	}{
		{"valid", 16, 16, ""},
		{"short RAND", 15, 16, "RAND"},
		{"long RAND", 17, 16, "RAND"},
		{"short AUTN", 16, 15, "AUTN"},
		{"long AUTN", 16, 17, "AUTN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue := &context.AmfUe{
				AuthenticationCtx: &models.Ausf_UEAU_UEAuthenticationCtx{
					AuthType: models.Ausf_UEAU_AuthType_5_G_AKA,
					Var5gAuthData: models.Ausf_UEAU_Av5gAka{
						Rand: strings.Repeat("ab", tc.randLen),
						Autn: strings.Repeat("cd", tc.autnLen),
					},
				},
			}
			msg, err := authenticationRequest(ue)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.Nil(t, msg)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, msg)
		})
	}
}
