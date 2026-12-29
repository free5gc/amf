package util

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/gin-gonic/gin"

	amf_context "github.com/free5gc/amf/internal/context"
)

// AuthenticatedNfId returns the NF instance ID the access token on c was issued to (the NRF puts the
// consumer's nfInstanceId in "sub"). It reports false when OAuth2 is not required, since there is
// then no authenticated identity to compare against.
//
// The token's signature, issuer, expiry and audience are verified by RouterAuthorizationCheck, which
// runs before the handlers; this only reads the claim from that verified token.
func AuthenticatedNfId(c *gin.Context) (nfId string, enforced bool) {
	if !amf_context.GetSelf().OAuth2Required.Load() {
		return "", false
	}
	fields := strings.Fields(c.Request.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return "", true
	}
	parts := strings.Split(fields[1], ".")
	if len(parts) != 3 {
		return "", true
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", true
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return "", true
	}
	return claims.Sub, true
}
