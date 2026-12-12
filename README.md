# coraza-forward-auth

Traefik `forwardAuth` 가 부르는 WAF 판정 서비스. [Coraza](https://coraza.io) + OWASP CRS(LTS) 를
프로세스 하나에 한 번만 올리고, 모든 라우트가 그것을 공유한다.

## 왜 플러그인이 아니라 별도 서비스인가

Traefik 의 Coraza WASM 플러그인은 라우터마다 CRS 를 따로 띄워 라우터 하나에 약 300MiB 를 썼고,
설정이 리로드될 때마다 전부 다시 띄웠다(2026-12-12, 라우터 6개에서 인그레스 노드가 NotReady).
이 서비스는 메모리 limit 이 걸린 자기 파드 안에서만 메모리를 쓰고, Traefik 리로드와 무관하다.

## 동작

```
클라이언트 → Traefik ─(forwardAuth: GET /auth + X-Forwarded-*)→ coraza-forward-auth
                     ←───────── 200 통과 / 403 차단 ─────────────
           → (2xx 면) sablier → 앱
```

- 원래 요청의 메서드·URI·호스트·클라이언트 IP 는 Traefik 이 넣는 `X-Forwarded-Method`·`-Uri`·
  `-Host`·`-For` 로, 나머지 헤더는 그대로 받는다. 바디는 Middleware 에서 `forwardBody: true` 를
  켠 라우트에서만 온다(Traefik 이 바디를 먼저 읽으므로 스트리밍·대용량 업로드 라우트에는 켜지 말 것).
- 응답은 볼 수 없다.
- 이 서비스가 응답하지 않으면 Traefik 은 원래 요청을 500 으로 끝낸다(fail-closed). 그래서 replica 2.

## 설정 (환경 변수)

| 변수 | 기본값 | 설명 |
|---|---|---|
| `WAF_MODE` | `DetectionOnly` | `DetectionOnly`: 항상 200, 탐지만 기록. `On`: 이상 점수 초과 시 403. 운영은 overlays/prod 에서 `On` |
| `WAF_SETUP_DIRECTIVES` | (없음) | CRS 규칙 **앞**에 넣을 지시어(예: `SecAction ... setvar:tx.*` 로 CRS 변수 조정) |
| `WAF_EXCLUSION_DIRECTIVES` | (없음) | CRS 규칙 **뒤**에 넣을 지시어(예: `SecRuleRemoveById 930130`) |
| `WAF_MAX_BODY_BYTES` | `1048576` | 검사할 바디 최대 크기. 넘는 부분은 검사하지 않고 통과 |
| `PORT` | `8080` | |

## 관측

- 로그(JSON): 규칙마다 `waf match`(rule·msg·data·uri·client), 이상 점수 초과 요청마다 `waf verdict`.
- `/metrics`: `waf_requests_total`, `waf_anomalous_requests_total`, `waf_blocked_requests_total`,
  `waf_check_duration_seconds_sum` — 모두 `host` 라벨.

## Traefik 쪽

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: waf
  namespace: traefik
spec:
  forwardAuth:
    address: http://coraza-forward-auth.coraza-forward-auth.svc.cluster.local/auth
    trustForwardHeader: false   # 클라이언트가 보낸 X-Forwarded-* 를 믿지 않는다
```

라우트에서 sablier 보다 **앞에** 둔다 — 차단된 요청이 잠든 앱을 깨우지 않는다.

## 측정 (로컬, 2코어, CRS LTS 4.25.2)

| | RSS |
|---|---|
| 기동 직후(초기화 125ms) | 50MiB |
| 요청 6,000건 · 동시 32 | 74MiB (약 1,300 req/s) |
| 추가 6,000건 · 동시 128 | 77~88MiB |

그래서 requests 96Mi · limit 256Mi 로 시작한다.

## CRS 기본값에서 바꾼 것

홈랩 앱들의 실제 요청에 맞춰 넓혔다(코드의 `directives()`).

- 허용 메서드에 `PUT PATCH DELETE` 추가 — REST API(pocket-aide·dear-baby 등). 기본값이면 규칙 911100 오탐.
- 허용 Content-Type 에 `application/octet-stream` 추가 — drop 의 파일 조각 업로드. 기본값이면 규칙 920420 오탐.

차단 모드로 바꾸기 전, 지난 7일 Traefik 액세스 로그의 고유 요청 1,802개를 On 으로 재생했다. 막힌 1,072개는
모두 스캐너 요청(`/.env`, `*.sql`, `phpinfo.php` 등)이었고, 원래 2xx/3xx 였던 요청 중 막힌 것은 없었다.
헤더는 로그에 없어 재생하지 못했다.
