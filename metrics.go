package main

import (
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"
)

// maxHosts 는 host 라벨 수의 상한이다. Traefik 라우트에 맞은 호스트만 들어오지만,
// 혹시 모를 카디널리티 폭증을 막는다.
const maxHosts = 200

type hostStats struct {
	requests, anomalous, blocked uint64
	durationSum                  float64
}

// metrics 는 Prometheus 텍스트 형식으로 내보내는 최소한의 카운터다.
type metrics struct {
	mu    sync.Mutex
	hosts map[string]*hostStats
}

func newMetrics() *metrics { return &metrics{hosts: map[string]*hostStats{}} }

func (m *metrics) observe(host string, anomalous, blocked bool, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.hosts[host]
	if !ok {
		if len(m.hosts) >= maxHosts {
			host = "other"
			if st, ok = m.hosts[host]; !ok {
				st = &hostStats{}
				m.hosts[host] = st
			}
		} else {
			st = &hostStats{}
			m.hosts[host] = st
		}
	}
	st.requests++
	if anomalous {
		st.anomalous++
	}
	if blocked {
		st.blocked++
	}
	st.durationSum += d.Seconds()
}

func (m *metrics) serve(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	hosts := make([]string, 0, len(m.hosts))
	snap := make(map[string]hostStats, len(m.hosts))
	for h, st := range m.hosts {
		hosts = append(hosts, h)
		snap[h] = *st
	}
	m.mu.Unlock()
	sort.Strings(hosts)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	write := func(name, help, typ string, val func(hostStats) string) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
		for _, h := range hosts {
			fmt.Fprintf(w, "%s{host=%q} %s\n", name, h, val(snap[h]))
		}
	}
	write("waf_requests_total", "Requests checked by the WAF.", "counter",
		func(s hostStats) string { return fmt.Sprint(s.requests) })
	write("waf_anomalous_requests_total", "Requests whose inbound anomaly score exceeded the threshold (rule 949110).", "counter",
		func(s hostStats) string { return fmt.Sprint(s.anomalous) })
	write("waf_blocked_requests_total", "Requests answered with a non-2xx verdict.", "counter",
		func(s hostStats) string { return fmt.Sprint(s.blocked) })
	write("waf_check_duration_seconds_sum", "Total time spent checking requests.", "counter",
		func(s hostStats) string { return fmt.Sprintf("%g", s.durationSum) })
}
