# syntax=docker/dockerfile:1
FROM golang:1.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/coraza-forward-auth .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/coraza-forward-auth /coraza-forward-auth
# 숫자로 둬야 kubelet 이 runAsNonRoot 를 확인할 수 있다(distroless 의 nonroot = 65532).
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/coraza-forward-auth"]
