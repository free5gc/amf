package consumer

import (
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/pkg/app"
	Namf_Communication "github.com/free5gc/openapi/amf/Comm"
	Nausf_UEAuthentication "github.com/free5gc/openapi/ausf/UEAU"
	Nnrf_NFDiscovery "github.com/free5gc/openapi/nrf/NFDisc"
	Nnrf_NFManagement "github.com/free5gc/openapi/nrf/NFMgmt"
	Nnssf_NSSelection "github.com/free5gc/openapi/nssf/NSSel"
	Npcf_AMPolicy "github.com/free5gc/openapi/pcf/AMPolCtrl"
	Npcf_UEPolicy "github.com/free5gc/openapi/pcf/UEPolCtrl"
	Nsmf_PDUSession "github.com/free5gc/openapi/smf/PDUSess"
	Nudm_SubscriberDataManagement "github.com/free5gc/openapi/udm/SDM"
	Nudm_UEContextManagement "github.com/free5gc/openapi/udm/UECM"
	"github.com/free5gc/util/nfheartbeat"
)

var consumer *Consumer

type ConsumerAmf interface {
	app.App
}

type Consumer struct {
	ConsumerAmf

	// consumer services
	*namfService
	*nnrfService
	*npcfService
	*nssfService
	*nsmfService
	*nudmService
	*nausfService
}

func GetConsumer() *Consumer {
	return consumer
}

func NewConsumer(amf ConsumerAmf) (*Consumer, error) {
	c := &Consumer{
		ConsumerAmf: amf,
	}

	c.namfService = &namfService{
		consumer:   c,
		ComClients: make(map[string]*Namf_Communication.APIClient),
	}

	c.nnrfService = &nnrfService{
		consumer:        c,
		nfMngmntClients: make(map[string]*Nnrf_NFManagement.APIClient),
		nfDiscClients:   make(map[string]*Nnrf_NFDiscovery.APIClient),
	}
	heartbeat, err := nfheartbeat.NewRunner(
		nrfRegistrar{c.nnrfService},
		func() int32 { return c.Config().GetNfHeartBeatTimer() },
		logger.ConsumerLog,
	)
	if err != nil {
		return nil, err
	}
	c.nnrfService.heartbeat = heartbeat

	c.npcfService = &npcfService{
		consumer:        c,
		AMPolicyClients: make(map[string]*Npcf_AMPolicy.APIClient),
		UEPolicyClients: make(map[string]*Npcf_UEPolicy.APIClient),
	}

	c.nssfService = &nssfService{
		consumer:           c,
		NSSelectionClients: make(map[string]*Nnssf_NSSelection.APIClient),
	}

	c.nsmfService = &nsmfService{
		consumer:          c,
		PDUSessionClients: make(map[string]*Nsmf_PDUSession.APIClient),
	}

	c.nudmService = &nudmService{
		consumer:                 c,
		SubscriberDMngmntClients: make(map[string]*Nudm_SubscriberDataManagement.APIClient),
		UEContextMngmntClients:   make(map[string]*Nudm_UEContextManagement.APIClient),
	}

	c.nausfService = &nausfService{
		consumer:                c,
		UEAuthenticationClients: make(map[string]*Nausf_UEAuthentication.APIClient),
	}
	consumer = c
	return c, nil
}
