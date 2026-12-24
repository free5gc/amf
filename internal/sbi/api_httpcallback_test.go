package sbi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/processor"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

func TestNotificationRoutesWithoutOAuthToken(t *testing.T) {
	amfContext := amf_context.GetSelf()
	previousOAuth := amfContext.OAuth2Required.Load()
	previousConfig := factory.AmfConfig
	t.Cleanup(func() {
		amfContext.OAuth2Required.Store(previousOAuth)
		factory.AmfConfig = previousConfig
	})
	amfContext.OAuth2Required.Store(true)
	factory.AmfConfig = &factory.Config{
		Configuration: &factory.Configuration{
			ServiceNameList: []string{string(models.Nrf_NFMgmt_ServiceName_NAMF_COMM)},
		},
	}

	router := newRouter(&Server{})
	for _, path := range []string{
		"/am-policy/test/update",
		"/am-policy/test/terminate",
		"/smContextStatus/imsi-208930000001155/1",
		"/n1-message-notify",
		"/deregistration/imsi-208930000001155",
	} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequestWithContext(
				t.Context(), http.MethodPost, factory.AmfCallbackResUriPrefix+path, strings.NewReader("{"),
			)
			req.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()

			router.ServeHTTP(response, req)

			// Malformed input lets the actual handler respond without invoking the processor.
			if path == "/n1-message-notify" {
				require.Equal(t, http.StatusUnsupportedMediaType, response.Code)
				require.Contains(t, response.Body.String(), "Unsupported Media Type")
			} else {
				require.Equal(t, http.StatusBadRequest, response.Code)
				require.Contains(t, response.Body.String(), "INVALID_MSG_FORMAT")
			}
		})
	}

	t.Run("non-notification services still require OAuth", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodPost, factory.AmfCommResUriPrefix+"/ue-contexts/test/n1-n2-messages", nil,
		)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		require.Equal(t, http.StatusUnauthorized, response.Code)
	})
}

type n1MessageNotifyTestAmf struct {
	ServerAmf
}

func (n1MessageNotifyTestAmf) Processor() *processor.Processor {
	return &processor.Processor{}
}

func TestHTTPN1MessageNotifyContentType(t *testing.T) {
	gin.SetMode(gin.TestMode)

	multipartBody := "--test-boundary\r\n" +
		"Content-Type: application/json\r\n" +
		"\r\n" +
		"{}\r\n" +
		"--test-boundary--\r\n"

	testCases := []struct {
		name        string
		contentType string
		body        string
		wantStatus  int
		wantCause   string
	}{
		{
			name:        "json null",
			contentType: "application/json",
			body:        `{"jsonData":null}`,
			wantStatus:  http.StatusUnsupportedMediaType,
		},
		{
			name:        "malformed json",
			contentType: "application/json",
			body:        "{",
			wantStatus:  http.StatusUnsupportedMediaType,
		},
		{
			name:        "text plain",
			contentType: "text/plain",
			body:        "hello",
			wantStatus:  http.StatusUnsupportedMediaType,
		},
		{
			name:       "missing content type",
			body:       `{"jsonData":null}`,
			wantStatus: http.StatusUnsupportedMediaType,
		},
		{
			name:        "unparseable content type",
			contentType: "multipart/related; boundary",
			body:        multipartBody,
			wantStatus:  http.StatusUnsupportedMediaType,
		},
		{
			name:        "multipart missing registration fields",
			contentType: "multipart/related; boundary=test-boundary",
			body:        multipartBody,
			wantStatus:  http.StatusBadRequest,
			wantCause:   "MANDATORY_IE_MISSING",
		},
		{
			name:        "multipart missing boundary",
			contentType: "multipart/related",
			body:        multipartBody,
			wantStatus:  http.StatusBadRequest,
			wantCause:   "INVALID_MSG_FORMAT",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			c.Request = httptest.NewRequestWithContext(
				t.Context(), http.MethodPost, "/n1-message-notify", strings.NewReader(tc.body),
			)
			if tc.contentType != "" {
				c.Request.Header.Set("Content-Type", tc.contentType)
			}

			server := &Server{ServerAmf: n1MessageNotifyTestAmf{}}
			server.HTTPN1MessageNotify(c)

			require.Equal(t, tc.wantStatus, response.Code)

			var problem map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &problem))

			var status int
			require.NoError(t, json.Unmarshal(problem["status"], &status))
			require.Equal(t, tc.wantStatus, status)

			if tc.wantStatus == http.StatusUnsupportedMediaType {
				require.Equal(t, "application/problem+json", response.Header().Get("Content-Type"))

				var title string
				require.NoError(t, json.Unmarshal(problem["title"], &title))
				require.Equal(t, "Unsupported Media Type", title)
				require.NotContains(t, problem, "cause")
			} else {
				var cause string
				require.NoError(t, json.Unmarshal(problem["cause"], &cause))
				require.Equal(t, tc.wantCause, cause)
			}
		})
	}
}
