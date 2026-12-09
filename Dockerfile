# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agent-firewall ./cmd/agent-firewall \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/fakeserver ./cmd/fakeserver

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/agent-firewall /out/fakeserver /usr/local/bin/
COPY policies /etc/agent-firewall/policies
COPY deploy/firewall.compose.yaml /etc/agent-firewall/firewall.yaml
USER nonroot
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/agent-firewall"]
CMD ["serve", "-config", "/etc/agent-firewall/firewall.yaml"]
