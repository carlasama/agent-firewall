package telemetry

import (
	"context"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// Metrics is a pipeline.OutcomeSink that exports Prometheus metrics. It uses
// its own registry, not the global one, so tests can build as many as they
// like.
type Metrics struct {
	reg             *prometheus.Registry
	decisions       *prometheus.CounterVec
	blocksByPolicy  *prometheus.CounterVec
	decisionLatency prometheus.Histogram
	upstreamLatency *prometheus.HistogramVec
	errors          *prometheus.CounterVec
	approvals       *prometheus.CounterVec
	approvalWait    prometheus.Histogram
	tainted         *prometheus.CounterVec
	withheld        *prometheus.CounterVec
}

// NewMetrics registers the firewall's metrics plus Go runtime and process
// collectors.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		reg: reg,
		decisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_firewall_decisions_total",
			Help: "Tool calls by final decision and tool.",
		}, []string{"decision", "tool"}),
		blocksByPolicy: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_firewall_blocks_by_policy_total",
			Help: "Blocked calls by the policy that blocked them; \"default-deny\" when no policy permitted.",
		}, []string{"policy"}),
		decisionLatency: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "agent_firewall_decision_duration_seconds",
			Help: "Time from receiving a call to deciding on it.",
			// 10µs .. ~80ms: decisions are expected in microseconds; the
			// project target is p95 < 10ms.
			Buckets: prometheus.ExponentialBuckets(10e-6, 2, 14),
		}),
		upstreamLatency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "agent_firewall_upstream_duration_seconds",
			Help:    "Time the upstream tool took, for forwarded calls.",
			Buckets: prometheus.DefBuckets,
		}, []string{"upstream"}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_firewall_errors_total",
			Help: "Calls with an error from the decider, upstream or an observer.",
		}, []string{"stage"}),
		approvals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_firewall_approvals_total",
			Help: "Human approval requests by result: approved, denied, timed_out, failed.",
		}, []string{"result"}),
		approvalWait: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "agent_firewall_approval_wait_seconds",
			Help:    "Time spent waiting for a human.",
			Buckets: []float64{1, 5, 15, 30, 60, 120, 300, 900, 3600},
		}),
		tainted: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_firewall_tainted_calls_total",
			Help: "Calls with at least one argument carrying content from untrusted output, by tool and decision.",
		}, []string{"tool", "decision"}),
		withheld: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_firewall_withheld_outputs_total",
			Help: "Tool outputs not returned to the agent because they could not be recorded for taint tracking.",
		}, []string{"tool"}),
	}
	reg.MustRegister(m.decisions, m.blocksByPolicy, m.decisionLatency, m.upstreamLatency, m.errors, m.approvals, m.approvalWait, m.tainted, m.withheld,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return m
}

// Record implements pipeline.OutcomeSink.
func (m *Metrics) Record(_ context.Context, o pipeline.Outcome) {
	d := string(o.Verdict.Decision)
	m.decisions.WithLabelValues(d, o.Call.Tool).Inc()
	m.decisionLatency.Observe(o.DecisionLatency.Seconds())
	if o.Verdict.Decision != pipeline.Allow {
		if len(o.Verdict.PolicyIDs) == 0 {
			m.blocksByPolicy.WithLabelValues("default-deny").Inc()
		}
		for _, id := range o.Verdict.PolicyIDs {
			m.blocksByPolicy.WithLabelValues(id).Inc()
		}
	}
	if o.Call.Taint.Tainted() {
		m.tainted.WithLabelValues(o.Call.Tool, d).Inc()
	}
	if o.Withheld {
		m.withheld.WithLabelValues(o.Call.Tool).Inc()
	}
	if a := o.Approval; a != nil {
		result := "failed"
		switch {
		case a.Result.TimedOut:
			result = "timed_out"
		case a.Result.Approved:
			result = "approved"
		case a.Result.By != "":
			result = "denied"
		}
		m.approvals.WithLabelValues(result).Inc()
		m.approvalWait.Observe(a.Wait.Seconds())
	}
	if o.Forwarded {
		m.upstreamLatency.WithLabelValues(o.Call.Upstream).Observe(o.UpstreamLatency.Seconds())
	}
	if o.Err != "" {
		stage := "decision"
		if o.Forwarded {
			stage = "after_decision"
		}
		m.errors.WithLabelValues(stage).Inc()
	}
}

// GaugeFunc registers a gauge read on every scrape (e.g. audit drop count).
func (m *Metrics) GaugeFunc(name, help string, f func() float64) {
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help}, f))
}

// Handler serves /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{Registry: m.reg})
}
