package consumer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/oauth2"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/nrf/AccTok"
	Npcf "github.com/free5gc/openapi/pcf/AMPolCtrl"
	Nsmf "github.com/free5gc/openapi/smf/PDUSess"
	Nudm "github.com/free5gc/openapi/udm/SDM"
	sbi_metrics "github.com/free5gc/util/metrics/sbi"
)

type CleanupKind string

const (
	cleanupHTTPS                  = "https"
	cleanupOAuthStage             = "oauth"
	CleanupSMF        CleanupKind = "smf-release"
	CleanupSDM        CleanupKind = "sdm-unsubscribe"
	CleanupPolicy     CleanupKind = "am-policy-delete"
)

// CleanupRequest contains no mutable UE pointer or NAS security material.
type CleanupRequest struct {
	Kind                                 CleanupKind
	Access                               models.AccessType
	SessionID                            int32
	NFID, URI, Reference, SUPI, TimeZone string
}
type CleanupLimits struct{ Token, Request time.Duration }

func (l CleanupLimits) normalized() (CleanupLimits, error) {
	if l.Token == 0 {
		l.Token = 5 * time.Second
	}
	if l.Request == 0 {
		l.Request = 5 * time.Second
	}
	if l.Token <= 0 || l.Request <= 0 || l.Token > 30*time.Second || l.Request > 30*time.Second {
		return l, fmt.Errorf("cleanup deadlines must be within (0,30s]")
	}
	return l, nil
}

type CleanupRemoteOutcome struct {
	OAuthHTTPStatus int
	Attempted       bool
	Request         CleanupRequest
	Accepted        bool // only an HTTP 2xx response, never eventual remote reclamation
	HTTPStatus      int  // zero means no HTTP response observed
	Stage           string
	Err             error
}

// PreparedCleanupRequest is immutable and single-audience. It never refreshes a
// token from Send: an expired token requires a new OUTSIDE-G preparation attempt.
type PreparedCleanupRequest struct {
	oauthRequired      bool
	consumerID, nrfURI string
	request            CleanupRequest
	token              oauth2.TokenSource
	expires            time.Time
	timeout            time.Duration
}

func (p *PreparedCleanupRequest) Identity() CleanupRequest { return p.request }
func cleanupService(kind CleanupKind) (models.Nrf_NFMgmt_ServiceName, models.Nrf_NFMgmt_NFType, error) {
	switch kind {
	case CleanupSMF:
		return models.Nrf_NFMgmt_ServiceName_NSMF_PDUSESSION, models.Nrf_NFMgmt_NFType_SMF, nil
	case CleanupSDM:
		return models.Nrf_NFMgmt_ServiceName_NUDM_SDM, models.Nrf_NFMgmt_NFType_UDM, nil
	case CleanupPolicy:
		return models.Nrf_NFMgmt_ServiceName_NPCF_AM_POLICY_CONTROL, models.Nrf_NFMgmt_NFType_PCF, nil
	}
	return "", "", fmt.Errorf("invalid cleanup kind")
}

// PrepareCleanupRequest MUST run without G/L/R/T. Unlike oauth.GetTokenCtx,
// this narrow path passes caller cancellation/deadline to the generated NRF API.
// No dependency change, shared token cache or background cancellation surrogate.
func (c *Consumer) PrepareCleanupRequest(
	parent context.Context,
	r CleanupRequest,
	limits CleanupLimits,
) (*PreparedCleanupRequest, CleanupRemoteOutcome) {
	o := CleanupRemoteOutcome{Request: r, Stage: "prepare"}
	l, err := limits.normalized()
	if err != nil {
		o.Err = err
		return nil, o
	}
	service, nfType, err := cleanupService(r.Kind)
	if err != nil {
		o.Err = err
		return nil, o
	}
	uri, err := url.Parse(r.URI)
	if err != nil || uri.Host == "" || uri.User != nil || (uri.Scheme != "http" && uri.Scheme != cleanupHTTPS) ||
		r.Reference == "" ||
		r.SUPI == "" {
		o.Err = fmt.Errorf("invalid cleanup routing identity")
		return nil, o
	}
	p := &PreparedCleanupRequest{request: r, timeout: l.Request}
	self := amf_context.GetSelf()
	p.oauthRequired = self.OAuth2Required.Load()
	p.consumerID = self.NfId
	p.nrfURI = self.NrfUri
	if err = parent.Err(); err != nil {
		o.Err = err
		return nil, o
	}
	if !p.oauthRequired {
		o.Stage = "prepared"
		return p, o
	}
	target, err := uuid.Parse(strings.TrimSpace(r.NFID))
	if err != nil || target.Version() != 4 {
		o.Stage = cleanupOAuthStage
		o.Err = fmt.Errorf("invalid cleanup NF instance ID")
		return nil, o
	}
	ctx, cancel := context.WithTimeout(parent, l.Token)
	defer cancel()
	cfg := AccTok.NewConfiguration()
	cfg.SetBasePath(p.nrfURI)
	tokenHTTP, err := cleanupHTTPClient(p.nrfURI, l.Token)
	if err != nil {
		o.Stage = cleanupOAuthStage
		o.Err = err
		return nil, o
	}
	defer tokenHTTP.CloseIdleConnections()
	cfg.SetHTTPClient(tokenHTTP)
	cfg.SetMetrics(func(method, path string, status int, duration float64) {
		o.OAuthHTTPStatus = status
		sbi_metrics.SbiMetricHook(method, path, status, duration)
	})
	req := &AccTok.AccessTokenRequestRequest{}
	req.SetGrantType("client_credentials")
	req.SetNfInstanceId(p.consumerID)
	req.SetNfType(models.Nrf_NFMgmt_NFType_AMF)
	req.SetTargetNfType(nfType)
	req.SetTargetNfInstanceId(r.NFID)
	req.SetScope(string(service))
	response, err := AccTok.NewAPIClient(cfg).AccessTokenRequestApi.AccessTokenRequest(ctx, req)
	if err != nil {
		o.Stage = cleanupOAuthStage
		o.Err = cleanupDiagnosticError(err)
		return nil, o
	}
	if response == nil || response.Nrf_AccTok_AccessTokenRsp == nil ||
		strings.TrimSpace(response.Nrf_AccTok_AccessTokenRsp.Access_token) == "" ||
		response.Nrf_AccTok_AccessTokenRsp.Expires_in <= 0 {
		o.Stage = cleanupOAuthStage
		o.Err = fmt.Errorf("invalid cleanup token response")
		return nil, o
	}
	token := response.Nrf_AccTok_AccessTokenRsp
	p.expires = time.Now().Add(time.Duration(token.Expires_in) * time.Second)
	p.token = oauth2.StaticTokenSource(
		&oauth2.Token{AccessToken: token.Access_token, TokenType: token.Token_type, Expiry: p.expires},
	)
	o.Stage = "prepared"
	return p, o
}

// SendPreparedCleanupRequest performs exactly the captured request with a finite
// deadline, and NO token acquisition or UE mutation. Caller must revalidate the
// resource/audience ownership under G immediately before calling, holding no L/R/T.
func (c *Consumer) SendPreparedCleanupRequest(parent context.Context, p *PreparedCleanupRequest) CleanupRemoteOutcome {
	if p == nil {
		return CleanupRemoteOutcome{Stage: "prepare", Err: fmt.Errorf("nil prepared cleanup request")}
	}
	o := CleanupRemoteOutcome{Request: p.request, Stage: "request"}
	if err := p.Ready(); err != nil {
		o.Stage = "oauth-readiness"
		o.Err = err
		return o
	}
	ctx, cancel := context.WithTimeout(parent, p.timeout)
	defer cancel()
	if p.token != nil {
		ctx = context.WithValue(ctx, openapi.ContextOAuth2, p.token)
	}
	hook := func(method, path string, status int, duration float64) {
		o.HTTPStatus = status
		sbi_metrics.SbiMetricHook(method, path, status, duration)
	}
	if err := ctx.Err(); err != nil {
		o.Stage = "request-canceled"
		o.Err = err
		return o
	}
	r := p.request
	requestHTTP, err := cleanupHTTPClient(r.URI, p.timeout)
	if err != nil {
		o.Stage = "request-configuration"
		o.Err = err
		return o
	}
	defer requestHTTP.CloseIdleConnections()
	o.Attempted = true
	switch r.Kind {
	case CleanupSMF:
		cfg := Nsmf.NewConfiguration()
		cfg.SetBasePath(r.URI)
		cfg.SetHTTPClient(requestHTTP)
		cfg.SetMetrics(hook)
		_, o.Err = Nsmf.NewAPIClient(cfg).IndividualSMContextApi.ReleaseSmContext(ctx, &Nsmf.ReleaseSmContextRequest{
			SmContextRef: &r.Reference,
			RequestBody: &models.ReleaseSmContextRequestBody{
				JsonData: &models.Smf_PDUSess_SmContextReleaseData{UeTimeZone: r.TimeZone},
			},
		})
	case CleanupSDM:
		cfg := Nudm.NewConfiguration()
		cfg.SetBasePath(r.URI)
		cfg.SetHTTPClient(requestHTTP)
		cfg.SetMetrics(hook)
		_, o.Err = Nudm.NewAPIClient(
			cfg,
		).SubscriptionDeletionApi.Unsubscribe(
			ctx,
			&Nudm.UnsubscribeRequest{UeId: &r.SUPI, SubscriptionId: &r.Reference},
		)
	case CleanupPolicy:
		cfg := Npcf.NewConfiguration()
		cfg.SetBasePath(r.URI)
		cfg.SetHTTPClient(requestHTTP)
		cfg.SetMetrics(hook)
		req := &Npcf.DeleteIndividualAMPolicyAssociationRequest{}
		req.SetPolAssoId(r.Reference)
		_, o.Err = Npcf.NewAPIClient(
			cfg,
		).IndividualAMPolicyAssociationDocumentApi.DeleteIndividualAMPolicyAssociation(
			ctx,
			req,
		)
	default:
		o.Err = fmt.Errorf("invalid prepared cleanup kind")
	}
	// HTTP acceptance and SDK decoding/transport failure are independent facts.
	o.Accepted = o.HTTPStatus >= 200 && o.HTTPStatus < 300
	if o.Err != nil {
		if errors.Is(o.Err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			o.Stage = "request-deadline"
		} else if o.HTTPStatus == 0 {
			o.Stage = "transport"
		} else {
			o.Stage = "http-or-response"
		}
	} else if o.Accepted {
		o.Stage = "request-accepted"
	} else {
		o.Stage = "http-or-response"
		o.Err = fmt.Errorf("cleanup returned no accepted HTTP response")
	}
	if o.Err != nil {
		o.Err = cleanupDiagnosticError(o.Err)
	}
	return o
}

// Ready is local-only and safe under G: no token acquisition or refresh.
func (p *PreparedCleanupRequest) Ready() error {
	if p == nil {
		return fmt.Errorf("nil prepared request")
	}
	self := amf_context.GetSelf()
	if self.OAuth2Required.Load() != p.oauthRequired || self.NfId != p.consumerID || self.NrfUri != p.nrfURI {
		return fmt.Errorf("cleanup OAuth consumer/config identity changed")
	}
	if !p.expires.IsZero() && !time.Now().Before(p.expires) {
		return fmt.Errorf("prepared cleanup token expired")
	}
	return nil
}

// Do not retain GenericOpenAPIError.RawBody/ErrorModel in diagnostic outcomes.
func cleanupDiagnosticError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	var api openapi.GenericOpenAPIError
	if errors.As(err, &api) {
		return fmt.Errorf("NF HTTP/response error (status %d)", api.ErrorStatus)
	}
	return errors.New(err.Error())
}

// Retirement requests do not follow redirects with an already-bound token or
// reference. Use the existing HTTP/2 implementation and AMF TLS/health settings,
// with a per-request client; no global client or dependency mutation.
func cleanupHTTPClient(rawURI string, timeout time.Duration) (*http.Client, error) {
	u, err := url.Parse(rawURI)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != cleanupHTTPS) {
		return nil, fmt.Errorf("invalid cleanup endpoint")
	}
	verify, readIdle, ping := openapi.TLSVerify, openapi.TransportReadIdleTimeout, openapi.TransportPingTimeout
	if cfg := factory.AmfConfig; cfg != nil {
		verify = cfg.GetTLSVerify()
		readIdle = cfg.GetReadIdleTimeout()
		ping = cfg.GetPingTimeout()
	}
	client := openapi.NewHttp2Client(u.Scheme == cleanupHTTPS, verify, timeout, readIdle, ping)
	client.CheckRedirect = openapi.RejectRedirects
	return client, nil
}
