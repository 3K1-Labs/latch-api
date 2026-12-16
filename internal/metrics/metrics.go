// Package metrics defines the Prometheus metrics exposed at /metrics.
// Metrics are package-level (registered once via promauto against the
// default registry) and read by internal/middleware.Metrics() and a small
// number of call sites in handler/service code that need outcome-level
// detail an HTTP middleware can't see on its own.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	HTTPRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Total HTTP requests, labeled by method, route path, and status code.",
		},
		[]string{"method", "path", "status"},
	)

	HTTPRequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "HTTP request latency in seconds, labeled by method and route path.",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"method", "path"},
	)

	AuthOTPRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "auth_otp_requests_total",
			Help: "Total OTP send attempts from POST /v1/auth/register, labeled by outcome.",
		},
		[]string{"outcome"}, // sent, error
	)

	AuthVerifyTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "auth_verify_total",
			Help: "Total OTP verification attempts from POST /v1/auth/verify, labeled by outcome.",
		},
		[]string{"outcome"}, // success, invalid, error
	)

	AuthRefreshTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "auth_refresh_total",
			Help: "Total refresh token rotations from POST /v1/auth/refresh, labeled by outcome.",
		},
		[]string{"outcome"}, // success, invalid
	)

	PricesCacheTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "prices_cache_total",
			Help: "Total price lookups against the Redis cache, labeled by hit or miss.",
		},
		[]string{"result"}, // hit, miss
	)

	// OnRampSessionsTotal counts on-ramp session creations by provider and
	// outcome. The money path had no instrumentation at all.
	OnRampSessionsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "onramp_sessions_total",
			Help: "On-ramp session creations by provider and outcome.",
		},
		[]string{"provider", "outcome"},
	)

	// OnRampRelayerRegistrationTotal counts attempts to register a deposit
	// reference with latch-relayer.
	//
	// This is the metric that matters most on this path. A session issued
	// without a registered reference produces a deposit the relayer cannot
	// match, which is swept to recovery instead of credited — the customer pays
	// and is never paid. Any sustained failure rate here is an incident.
	OnRampRelayerRegistrationTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "onramp_relayer_registration_total",
			Help: "Deposit-reference registrations with latch-relayer, by outcome.",
		},
		[]string{"outcome"},
	)

	// Context rules (context-rules fix guide F15).

	// ContextRuleSelectionFailuresTotal counts transactions no rule could
	// authorize: no_usable_rule, or policy_read when a policy couldn't be read.
	ContextRuleSelectionFailuresTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "context_rule_selection_failures_total",
			Help: "Context rule selections that found no usable rule, by reason.",
		},
		[]string{"reason"},
	)

	// ContextRuleContractErrorsTotal counts smart-account contract errors
	// decoded from simulation. A spike in 3002/3016 means rules are changing
	// under built transactions.
	ContextRuleContractErrorsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "context_rule_contract_errors_total",
			Help: "Smart-account contract errors seen in simulation, by contract error code.",
		},
		[]string{"code"},
	)

	// ContextRuleSyncReindexedTotal and ContextRuleSyncFailuresTotal count
	// accounts the rule-event sync re-indexed, or failed to (into the retry set).
	ContextRuleSyncReindexedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "context_rule_sync_reindexed_total",
		Help: "Accounts re-indexed by the context rule event sync.",
	})
	ContextRuleSyncFailuresTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "context_rule_sync_failures_total",
		Help: "Account re-indexes that failed during the context rule event sync.",
	})

	// ContextRuleSyncLastSuccess is when a sweep last completed; alert when
	// it falls well behind the sweep interval.
	ContextRuleSyncLastSuccess = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "context_rule_sync_last_success_timestamp_seconds",
		Help: "Unix time the context rule event sync last completed a sweep.",
	})

	// ContextRuleScanCapHitsTotal counts rule scans that stopped at the id cap
	// before finding every live rule: that account's rules are only partly seen.
	ContextRuleScanCapHitsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "context_rule_scan_cap_hits_total",
		Help: "Context rule scans that reached the rule-id cap before finding every live rule.",
	})

	// SponsoredAdminCallsTotal counts sponsored calls handed to the gasless
	// service, by contract function.
	SponsoredAdminCallsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sponsored_admin_calls_total",
			Help: "Sponsored calls submitted through latch-relayer-gasless, by contract function.",
		},
		[]string{"function"},
	)
)
