// coraza-forward-auth 는 Traefik forwardAuth 가 부르는 WAF 판정 서비스다.
//
// Traefik 은 원래 요청 대신 GET /auth 를 보내고, 원래 요청의 메서드·URI·호스트·클라이언트
// IP 를 X-Forwarded-* 헤더에, 나머지 헤더는 그대로 담는다(forwardBody 를 켜면 바디도).
// 이 서비스는 그것으로 원래 요청을 재구성해 Coraza + OWASP CRS(LTS) 로 검사하고,
// 통과면 200, 차단이면 403 을 돌려준다. Traefik 은 2xx 면 원래 요청을 백엔드로 넘긴다.
//
// WAF 인스턴스는 프로세스에 하나뿐이고 모든 라우트가 공유한다. CRS 는 시작할 때 한 번만 읽는다.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	lts "github.com/corazawaf/coraza-coreruleset/lts/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jcchavezs/mergefs"
)

// anomalyRuleID 는 CRS 의 인바운드 이상 점수 판정 규칙이다. 이 규칙이 걸리면
// SecRuleEngine On 에서는 차단된다. DetectionOnly 에서는 "차단됐을 요청" 으로 센다.
const anomalyRuleID = 949110

// skipHeaders 는 WAF 에 그대로 넘기지 않는 헤더다. Traefik 이 붙인 X-Forwarded-* 는 재구성에 쓰고,
// 나머지 원래 헤더는 그대로 검사한다.
var skipHeaders = map[string]bool{
	"X-Forwarded-Method": true,
	"X-Forwarded-Uri":    true,
	"X-Forwarded-Host":   true,
	"X-Forwarded-Proto":  true,
	"X-Forwarded-Port":   true,
	"X-Forwarded-For":    true,
	"Content-Length":     true,
}

type config struct {
	addr         string
	mode         string // DetectionOnly | On
	setup        string // CRS 규칙보다 앞에 넣을 지시어(tx 변수 조정 등)
	exclusions   string // CRS 규칙 뒤에 넣을 지시어(SecRuleRemoveById 같은 예외)
	maxBodyBytes int64
}

func loadConfig() (config, error) {
	c := config{
		addr:         ":" + getenv("PORT", "8080"),
		mode:         getenv("WAF_MODE", "DetectionOnly"),
		setup:        os.Getenv("WAF_SETUP_DIRECTIVES"),
		exclusions:   os.Getenv("WAF_EXCLUSION_DIRECTIVES"),
		maxBodyBytes: 1 << 20,
	}
	if c.mode != "DetectionOnly" && c.mode != "On" {
		return c, fmt.Errorf("WAF_MODE 는 DetectionOnly 또는 On: %q", c.mode)
	}
	if v := os.Getenv("WAF_MAX_BODY_BYTES"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return c, fmt.Errorf("WAF_MAX_BODY_BYTES: 양의 정수: %q", v)
		}
		c.maxBodyBytes = n
	}
	return c, nil
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// directives 는 WAF 설정이다. 요청 바디는 Traefik 이 forwardBody 로 넘긴 경우에만 들어오고,
// 응답은 이 구조로는 볼 수 없으므로 끈다. 감사 로그는 파일로 쓰므로 끄고, 탐지는 콜백으로 남긴다.
//
// CRS 기본값 두 가지를 이 홈랩 앱들에 맞게 넓힌다(CRS 초기화 규칙 901 보다 먼저 정해야 한다).
//   - 메서드: REST API 가 PUT·PATCH·DELETE 를 쓴다(기본은 GET HEAD POST OPTIONS — 규칙 911100).
//   - Content-Type: 파일 조각 업로드가 application/octet-stream 으로 온다(규칙 920420).
//
// WAF_SETUP_DIRECTIVES 는 CRS 규칙 앞에, WAF_EXCLUSION_DIRECTIVES 는 뒤에 들어간다.
func directives(c config) string {
	parts := []string{
		"Include @coraza.conf-recommended",
		"SecRuleEngine " + c.mode,
		"SecRequestBodyAccess On",
		"SecRequestBodyLimit " + strconv.FormatInt(c.maxBodyBytes, 10),
		"SecRequestBodyInMemoryLimit " + strconv.FormatInt(c.maxBodyBytes, 10),
		"SecRequestBodyLimitAction ProcessPartial",
		"SecResponseBodyAccess Off",
		"SecAuditEngine Off",
		"Include @crs-setup-lts.conf.example",
		`SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'"`,
		`SecAction "id:900220,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/octet-stream|'"`,
	}
	if c.setup != "" {
		parts = append(parts, c.setup)
	}
	parts = append(parts, "Include @owasp_crs_lts/*.conf")
	if c.exclusions != "" {
		parts = append(parts, c.exclusions)
	}
	return strings.Join(parts, "\n")
}

// txState 는 한 요청 동안 탐지된 규칙을 모은다. Coraza 의 에러 콜백은 트랜잭션 ID 만 주므로
// ID 로 찾아 붙인다.
type txState struct {
	rules   []int
	anomaly bool
}

type server struct {
	waf     coraza.WAF
	mode    string
	maxBody int64
	log     *slog.Logger
	states  sync.Map // tx ID → *txState
	metrics *metrics
}

func newWAF(c config, onMatch func(types.MatchedRule)) (coraza.WAF, error) {
	cfg := coraza.NewWAFConfig().
		WithRootFS(mergefs.Merge(lts.FS, corazaconf.FS)).
		WithErrorCallback(onMatch).
		WithDirectives(directives(c))
	return coraza.NewWAF(cfg)
}

func newServer(c config, logger *slog.Logger) (*server, error) {
	s := &server{mode: c.mode, maxBody: c.maxBodyBytes, log: logger, metrics: newMetrics()}
	waf, err := newWAF(c, s.onMatch)
	if err != nil {
		return nil, err
	}
	s.waf = waf
	return s, nil
}

func (s *server) onMatch(mr types.MatchedRule) {
	id := mr.Rule().ID()
	if v, ok := s.states.Load(mr.TransactionID()); ok {
		st := v.(*txState)
		st.rules = append(st.rules, id)
		if id == anomalyRuleID {
			st.anomaly = true
		}
	}
	// 0 은 CRS 의 내부 마커성 매치다. 사람이 볼 탐지만 남긴다.
	if id == 0 {
		return
	}
	var data string
	if md := mr.MatchedDatas(); len(md) > 0 {
		data = md[0].Variable().Name() + ":" + md[0].Key() + "=" + truncate(md[0].Value(), 200)
	}
	s.log.Warn("waf match",
		"tx", mr.TransactionID(),
		"rule", id,
		"severity", mr.Rule().Severity().String(),
		"msg", mr.Message(),
		"data", data,
		"uri", truncate(mr.URI(), 300),
		"client", mr.ClientIPAddress(),
	)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// clientIP 는 Traefik 이 trustForwardHeader:false 로 넣은 X-Forwarded-For(=실제 연결 주소)를 쓴다.
func clientIP(r *http.Request) string {
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		return host
	}
	if i := strings.IndexByte(xff, ','); i >= 0 {
		xff = xff[:i]
	}
	return strings.TrimSpace(xff)
}

func (s *server) handleAuth(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	method := r.Header.Get("X-Forwarded-Method")
	if method == "" {
		method = r.Method
	}
	uri := r.Header.Get("X-Forwarded-Uri")
	if uri == "" {
		uri = "/"
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}

	tx := s.waf.NewTransaction()
	// Close 뒤에는 tx 가 Coraza 의 풀로 돌아가 다른 요청이 재사용하므로, ID 는 미리 잡아 두고
	// Close 다음에는 tx 를 건드리지 않는다.
	id := tx.ID()
	st := &txState{}
	s.states.Store(id, st)
	defer func() {
		tx.ProcessLogging()
		s.states.Delete(id)
		_ = tx.Close()
	}()

	tx.ProcessConnection(clientIP(r), 0, "", 0)
	tx.SetServerName(host)
	tx.ProcessURI(uri, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", host)
	for k, vs := range r.Header {
		if skipHeaders[k] {
			continue
		}
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	if r.ContentLength > 0 {
		tx.AddRequestHeader("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}

	it := tx.ProcessRequestHeaders()
	if it == nil && r.Body != nil {
		var err error
		it, _, err = tx.ReadRequestBodyFrom(io.LimitReader(r.Body, s.maxBody))
		if err != nil {
			s.log.Error("read body", "err", err)
		}
		if it == nil {
			if it, err = tx.ProcessRequestBody(); err != nil {
				s.log.Error("process body", "err", err)
			}
		}
	}

	blocked := it != nil
	s.metrics.observe(host, st.anomaly, blocked, time.Since(start))
	if st.anomaly || blocked {
		s.log.Info("waf verdict",
			"tx", id, "host", host, "method", method, "uri", truncate(uri, 300),
			"client", clientIP(r), "rules", st.rules, "blocked", blocked, "mode", s.mode)
	}
	if blocked {
		status := it.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		http.Error(w, http.StatusText(status), status)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	c, err := loadConfig()
	if err != nil {
		logger.Error("config", "err", err)
		os.Exit(1)
	}
	start := time.Now()
	s, err := newServer(c, logger)
	if err != nil {
		logger.Error("waf init", "err", err)
		os.Exit(1)
	}
	logger.Info("waf ready", "mode", c.mode, "crs_lts", lts.Version, "init", time.Since(start).String())

	mux := http.NewServeMux()
	mux.HandleFunc("/auth", s.handleAuth)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /metrics", s.metrics.serve)

	srv := &http.Server{
		Addr:              c.addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	logger.Info("listening", "addr", c.addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("serve", "err", err)
		os.Exit(1)
	}
}
