package main

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/sirosfoundation/siros-vc/internal/configuration"
	"github.com/sirosfoundation/siros-vc/internal/issuer/apiv1"
	"github.com/sirosfoundation/siros-vc/internal/issuer/grpcserver"
	"github.com/sirosfoundation/siros-vc/internal/issuer/httpserver"
	"github.com/sirosfoundation/siros-vc/internal/legacyclaims"
	"github.com/sirosfoundation/siros-vc/internal/trace"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"
)

type service interface {
	Close(ctx context.Context) error
}

func main() {
	var (
		wg                 = &sync.WaitGroup{}
		ctx                = context.Background()
		services           = make(map[string]service)
		serviceName string = "issuer"
	)

	cfg, err := configuration.New(ctx, serviceName)
	if err != nil {
		panic(err)
	}

	if cfg.Issuer == nil {
		panic("issuer configuration is required but not found in config file")
	}

	log, err := logger.New(serviceName, cfg.Common.Log.FolderPath, model.BoolVal(cfg.Common.Production, true))
	if err != nil {
		panic(err)
	}
	legacyclaims.Warn(log.New("configuration"), cfg.Deprecations)

	// main function log
	mainLog := log.New("main")

	tracer, err := trace.New(ctx, cfg, serviceName, log)
	if err != nil {
		panic(err)
	}

	apiv1Client, err := apiv1.New(ctx, cfg, tracer, log)
	if err != nil {
		panic(err)
	}

	httpService, err := httpserver.New(ctx, cfg, apiv1Client, tracer, log)
	services["httpService"] = httpService
	if err != nil {
		panic(err)
	}

	grpcService, err := grpcserver.New(ctx, cfg, apiv1Client, log)
	services["grpcService"] = grpcService
	if err != nil {
		panic(err)
	}

	// Handle sigterm and await termChan signal
	termChan := make(chan os.Signal, 1)
	signal.Notify(termChan, syscall.SIGINT, syscall.SIGTERM)

	<-termChan // Blocks here until interrupted

	mainLog.Info("HALTING SIGNAL!")

	for serviceName, service := range services {
		if err := service.Close(ctx); err != nil {
			mainLog.Trace("serviceName", serviceName, "error", err)
		}
	}

	// The audit sink closes after the request servers, not with them.
	//
	// It is built inside apiv1 - it signs with the issuer's key, which
	// does not exist until then - but its destination is a file handle
	// or a socket this process owns, so closing it is this function's
	// job.
	//
	// Afterwards, because grpcService.Close is a GracefulStop: it
	// blocks while issuance requests already in flight finish, and each
	// of those still records what it issued. Closing the sink in the
	// loop above would have done it in map order, which Go randomises,
	// so roughly a third of shutdowns closed the sink first and left
	// those in-flight issuances writing to a closed file or socket -
	// returning an unaudited credential where the deployment fails
	// open, and refusing an already-signed one where it fails closed.
	if err := apiv1Client.AuditService().Close(ctx); err != nil {
		mainLog.Trace("serviceName", "auditService", "error", err)
	}

	if err := tracer.Shutdown(ctx); err != nil {
		mainLog.Error(err, "Tracer shutdown")
	}

	wg.Wait() // Block here until are workers are done

	mainLog.Info("Stopped")
}
