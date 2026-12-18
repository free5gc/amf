package gmm

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
)

// Regression for free5gc/free5gc#1524: when NRF has no UDM SDM instance,
// getSubscribedNssai must give up after a bounded retry instead of blocking the
// registration handler forever.
func TestGetSubscribedNssaiUdmDiscoveryIsBounded(t *testing.T) {
	// NewConsumer replaces an unexported singleton, so run in a separate process
	// (same approach as TestSmfSelectionFailureReturnsPayload).
	const childEnv = "AMF_TEST_UDM_SDM_SELECTION_CHILD"
	if os.Getenv(childEnv) != "1" {
		executable, err := os.Executable()
		require.NoError(t, err)
		cmd := exec.CommandContext(t.Context(), executable,
			"-test.run=^TestGetSubscribedNssaiUdmDiscoveryIsBounded$", "-test.count=1", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}

	self := context.GetSelf()
	oldNrfUri := self.NrfUri
	oldOAuth := self.OAuth2Required.Load()
	oldConfig := factory.AmfConfig
	t.Cleanup(func() {
		self.NrfUri = oldNrfUri
		self.OAuth2Required.Store(oldOAuth)
		factory.AmfConfig = oldConfig
	})
	ue := newGutiTestUe(t, false)
	ue.Supi = "imsi-208930000000001"
	self.OAuth2Required.Store(false)
	_, err := consumer.NewConsumer(nssaiTestApp{})
	require.NoError(t, err)

	var discoveryCalls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/nnrf-disc/v1/nf-instances" {
			discoveryCalls.Add(1)
		}
		// No UDM registered.
		w.WriteHeader(http.StatusNotFound)
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	t.Cleanup(server.Close)
	self.NrfUri = server.URL

	done := make(chan struct{})
	go func() {
		getSubscribedNssai(ue)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("getSubscribedNssai did not return while NRF has no UDM SDM instance")
	}
	require.Empty(t, ue.NudmSDMUri)
	require.GreaterOrEqual(t, discoveryCalls.Load(), int32(2), "transient NRF failures must be retried")
}
