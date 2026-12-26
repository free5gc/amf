package consumer

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/h2non/gock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func TestRetryWithTimeout(t *testing.T) {
	errFail := errors.New("nssf not found")

	tests := []struct {
		name     string
		timeout  time.Duration
		interval time.Duration
		// failures is the number of leading calls that fail; -1 means every call fails
		failures     int
		wantErr      bool
		minCalls     int
		maxCalls     int
		wantErrInMsg string
	}{
		{
			name:     "success on first attempt",
			timeout:  50 * time.Millisecond,
			interval: 10 * time.Millisecond,
			failures: 0,
			minCalls: 1,
			maxCalls: 1,
		},
		{
			name:     "success after retries",
			timeout:  500 * time.Millisecond,
			interval: 5 * time.Millisecond,
			failures: 2,
			minCalls: 3,
			maxCalls: 3,
		},
		{
			name:         "give up after timeout and wraps last error",
			timeout:      50 * time.Millisecond,
			interval:     20 * time.Millisecond,
			failures:     -1,
			wantErr:      true,
			minCalls:     2,
			maxCalls:     4,
			wantErrInMsg: "NSSF selection timeout after 50ms",
		},
		{
			name:         "interval longer than timeout tries exactly once",
			timeout:      10 * time.Millisecond,
			interval:     time.Second,
			failures:     -1,
			wantErr:      true,
			minCalls:     1,
			maxCalls:     1,
			wantErrInMsg: "NSSF selection timeout after 10ms",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			start := time.Now()
			err := retryWithTimeout(tt.timeout, tt.interval, func() error {
				calls++
				if tt.failures < 0 || calls <= tt.failures {
					return errFail
				}
				return nil
			})

			if tt.wantErr {
				assert.ErrorIs(t, err, errFail)
				assert.ErrorContains(t, err, tt.wantErrInMsg)
			} else {
				assert.NoError(t, err)
			}
			assert.GreaterOrEqual(t, calls, tt.minCalls)
			assert.LessOrEqual(t, calls, tt.maxCalls)
			assert.Less(t, time.Since(start), time.Second)
		})
	}
}

// The product budget must allow at least one retry, otherwise a transient
// NRF hiccup would immediately reject the UE.
func TestNssfSelectionBudget(t *testing.T) {
	assert.Positive(t, nssfSelectionRetryInterval)
	assert.Greater(t, nssfSelectionTimeout, nssfSelectionRetryInterval)
}

func TestNSSelectionGetForPduSessionKeepsNssfCache(t *testing.T) {
	const (
		cachedNssfID       = "cached-nssf"
		cachedNssfUri      = "http://127.0.0.11:8000"
		replacementNssfID  = "replacement-nssf"
		replacementNssfUri = "http://127.0.0.12:8000"
	)

	self := amf_context.GetSelf()
	oldOAuth := self.OAuth2Required.Load()
	self.OAuth2Required.Store(false)
	t.Cleanup(func() { self.OAuth2Required.Store(oldOAuth) })

	tests := []struct {
		name        string
		setup       func(*amf_context.AmfUe)
		wantNssfID  string
		wantNssfUri string
	}{
		{
			name: "HTTP error",
			setup: func(*amf_context.AmfUe) {
				gock.New("http://127.0.0.11:8000").
					Get("/nnssf-nsselection/v2/network-slice-information").
					Reply(http.StatusForbidden).
					JSON(models.ProblemDetails{
						Status: http.StatusForbidden,
						Cause:  "SNSSAI_NOT_SUPPORTED",
					})
			},
			wantNssfID:  cachedNssfID,
			wantNssfUri: cachedNssfUri,
		},
		{
			name: "canceled request",
			setup: func(*amf_context.AmfUe) {
				gock.New("http://127.0.0.11:8000").
					Get("/nnssf-nsselection/v2/network-slice-information").
					ReplyError(context.Canceled)
			},
			wantNssfID:  cachedNssfID,
			wantNssfUri: cachedNssfUri,
		},
		{
			name: "stale failure after replacement",
			setup: func(ue *amf_context.AmfUe) {
				gock.New("http://127.0.0.11:8000").
					Get("/nnssf-nsselection/v2/network-slice-information").
					Map(func(req *http.Request) *http.Request {
						ue.NssfId = replacementNssfID
						ue.NssfUri = replacementNssfUri
						return req
					}).
					ReplyError(errors.New("connection refused"))
			},
			wantNssfID:  replacementNssfID,
			wantNssfUri: replacementNssfUri,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldConsumer := consumer
			t.Cleanup(func() { consumer = oldConsumer })
			c := newNrfTestConsumer(t)
			ue := newTestAmfContext().NewAmfUe("")
			t.Cleanup(ue.Remove)
			ue.NssfId = cachedNssfID
			ue.NssfUri = cachedNssfUri
			tt.setup(ue)

			_, problemDetails, err := c.NSSelectionGetForPduSession(ue, models.Snssai{Sst: 1})
			require.True(t, gock.IsDone(), "the cached NSSF must have been called")
			require.True(t, problemDetails != nil || err != nil)
			require.Equal(t, tt.wantNssfID, ue.NssfId)
			require.Equal(t, tt.wantNssfUri, ue.NssfUri)
		})
	}
}
