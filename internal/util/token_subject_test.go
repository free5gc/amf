package util

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	amf_context "github.com/free5gc/amf/internal/context"
)

func ctxWithAuthorization(authorization string) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	if authorization != "" {
		c.Request.Header.Set("Authorization", authorization)
	}
	return c
}

func TestAuthenticatedNfId(t *testing.T) {
	self := amf_context.GetSelf()
	saved := self.OAuth2Required.Load()
	t.Cleanup(func() { self.OAuth2Required.Store(saved) })

	token := "x." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"nf-123"}`)) + ".y"
	cases := []struct {
		name     string
		oauth    bool
		header   string
		wantId   string
		wantEnfd bool
	}{
		{"oauth off: nothing to enforce", false, "Bearer " + token, "", false},
		{"valid token", true, "Bearer " + token, "nf-123", true},
		{"scheme is case-insensitive", true, "bearer " + token, "nf-123", true},
		{"missing header", true, "", "", true},
		{"not a bearer token", true, "Basic abc", "", true},
		{"not a JWT", true, "Bearer abc", "", true},
		{"payload not base64", true, "Bearer x.!!!.y", "", true},
		{"payload not JSON", true, "Bearer x." + base64.RawURLEncoding.EncodeToString([]byte("nope")) + ".y", "", true},
		{"no sub claim", true, "Bearer x." + base64.RawURLEncoding.EncodeToString([]byte(`{}`)) + ".y", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			self.OAuth2Required.Store(tc.oauth)
			id, enforced := AuthenticatedNfId(ctxWithAuthorization(tc.header))
			if id != tc.wantId || enforced != tc.wantEnfd {
				t.Errorf("got (%q, %v), want (%q, %v)", id, enforced, tc.wantId, tc.wantEnfd)
			}
		})
	}
}
