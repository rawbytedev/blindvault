// Package api implements BlindVault HTTP server wiring, middleware, and request handling.
package api

import (
	"context"
	"net/http"
	"time"

	"github.com/rawbytedev/blindvault/v2/internal/auth"
	"github.com/rawbytedev/blindvault/v2/internal/service"
	"github.com/rawbytedev/blindvault/v2/internal/storage"
	"github.com/rawbytedev/blindvault/v2/pkg/logger"
	"github.com/rawbytedev/blindvault/v2/pkg/metrics"
)

// Server provides the HTTP server, middleware, and credential service for BlindVault.
type Server struct {
	httpServer        *http.Server
	config            *service.Config
	jwtValidator      *auth.JWTValidator
	rateLimiter       *RateLimiter
	credentialService service.CredentialIssuer
	metrics           metrics.MetricsReporter
	revocationStore   storage.RevocationStore
	demoStore         *DemoStore
}

// NewServer initializes a new Server with the given configuration, setting up storage, services, and HTTP handlers.
func NewServer(cfg *service.Config) (*Server, error) {
	// Init storage
	var nullifierStore storage.NullifierStore
	var revocationStore storage.RevocationStore
	var demo *DemoStore
	metricsReporter := GetMetrics()
	if cfg.UseMemoryStore {
		nullifierStore = storage.NewInMemoryNullifierStore()
		revocationStore = storage.NewInMemoryRevocationStore()
	} else {
		redisClient, err := storage.NewRedisClient(cfg.RedisAddr, cfg.RedisPassword, cfg.RedisDB)
		if err != nil {
			return nil, err
		}
		nullifierStore = storage.NewRedisNullifierStoreWithClient(redisClient, time.Duration(cfg.RedisExpiration)*time.Second)
		// Revocation store: use separate Redis if configured, otherwise reuse main client
		if cfg.RevocationRedisAddr != "" {
			revClient, err := storage.NewRedisClient(cfg.RevocationRedisAddr, cfg.RevocationRedisPassword, cfg.RevocationRedisDB)
			if err != nil {
				return nil, err
			}
			revocationStore = storage.NewRedisRevocationStore(revClient)
		} else {
			revocationStore = storage.NewRedisRevocationStore(redisClient)
		}
	}
	credService := service.NewCredentialService(cfg, nullifierStore, revocationStore, metricsReporter)
	jwtconfig := auth.ValidatorConfig{
		Secret:   cfg.AuthSecret,
		Issuer:   cfg.JWTIssuer,
		Audience: cfg.JWTAudience,
	}
	jwtValidator := auth.NewJWTValidator(jwtconfig)
	rateLimiter := NewRateLimiter(cfg.RateLimit, cfg.RateLimitBurst, cfg.MaxClients)
	if cfg.UseDemo {
		demo = NewDemoStore()
	}
	s := &Server{
		config:            cfg,
		jwtValidator:      jwtValidator,
		rateLimiter:       rateLimiter,
		credentialService: credService,
		metrics:           metricsReporter,
		revocationStore:   revocationStore,
		demoStore:         demo,
	}

	mux := http.NewServeMux()
	// Chain middlewares: Recovery -> Logger -> (Auth/RateLimit) -> Handler
	mux.HandleFunc("POST /v1/credential/issue",
		s.RecoveryMiddleware(
			s.LoggerMiddleware(
				s.RateLimitMiddleware(
					s.BodyLimitMiddleware(1<<20)(
						s.RequireRole("issuer")(s.handleIssue),
					),
				),
			),
		),
	)
	mux.HandleFunc("POST /v1/credential/consume",
		s.RecoveryMiddleware(
			s.LoggerMiddleware(
				s.RateLimitMiddleware(
					s.BodyLimitMiddleware(1<<20)(s.handleConsume),
				),
			),
		),
	)
	mux.HandleFunc("POST /v1/admin/revoke",
		s.RecoveryMiddleware(
			s.LoggerMiddleware(
				s.RateLimitMiddleware(
					s.BodyLimitMiddleware(1<<20)(
						s.RequireRole("admin")(s.handleAdminRevoke),
					),
				),
			),
		),
	)
	mux.HandleFunc("DELETE /v1/admin/revoke",
		s.RecoveryMiddleware(
			s.LoggerMiddleware(
				s.RateLimitMiddleware(
					s.BodyLimitMiddleware(1<<20)(
						s.RequireRole("admin")(s.handleAdminUnrevoke),
					),
				),
			),
		),
	)
	mux.HandleFunc("GET /v1/admin/revocations",
		s.RecoveryMiddleware(
			s.LoggerMiddleware(
				s.RateLimitMiddleware(
					s.BodyLimitMiddleware(1<<20)(
						s.RequireRole("admin")(s.handleAdminListRevocations),
					),
				),
			),
		),
	)
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /metrics", s.metricsHandler)
	if demo != nil {
		mux.HandleFunc("POST /demo/store",
			s.RecoveryMiddleware(
				s.BodyLimitMiddleware(1<<20)(s.LoggerMiddleware(s.handleStoreCredential)),
			),
		)

		mux.HandleFunc("GET /demo/retrieve",
			s.RecoveryMiddleware(
				s.BodyLimitMiddleware(1<<20)(s.LoggerMiddleware(s.handleRetrieveCredential)),
			),
		)
	}
	s.httpServer = &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	return s, nil
}

// Start begins serving HTTP requests and periodically cleans up rate limiter state.
func (s *Server) Start() error {
	logger.Info(context.Background()).Str("addr", s.config.ListenAddr).Msg("starting server")
	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			s.rateLimiter.Cleanup()
		}
	}()
	return s.httpServer.ListenAndServe()
}

// Shutdown gracefully stops the HTTP server and closes backend resources.
func (s *Server) Shutdown(ctx context.Context) error {
	logger.Info(ctx).Msg("shutting down server")
	if s == nil {
		return nil
	}
	if s.credentialService != nil {
		if err := s.credentialService.Close(); err != nil {
			logger.Error(ctx).Err(err).Msg("failed to close credential service")
		}
	}
	if s.httpServer == nil {
		return nil
	}
	return s.httpServer.Shutdown(ctx)
}
