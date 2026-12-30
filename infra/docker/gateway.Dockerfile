# The gateway of the single server (apps/gateway): one static program and the list of public certificate authorities, nothing else.
# No shell, no system libraries: what isn't there can't have a hole. The tests run here, so an image that fails them can't be built.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY apps/gateway/go.mod apps/gateway/go.sum ./
RUN go mod download && go mod verify
COPY apps/gateway/*.go ./
ENV CGO_ENABLED=0
RUN test -z "$(gofmt -l .)" && go vet ./... && go test ./...
ARG TARGETOS TARGETARCH
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/dnb-gateway . && mkdir -m 700 /out/data
# The licences of what is inside the program go with it.
RUN { cat /usr/local/go/LICENSE; for m in $(go list -m -f '{{if not .Main}}{{.Dir}}{{end}}' all); do printf '\n==== %s\n' "${m#/go/pkg/mod/}"; cat "$m/LICENSE"; done; } > /out/LICENSES

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/dnb-gateway /dnb-gateway
COPY --from=build /out/LICENSES /LICENSES
COPY LICENSE NOTICE /
# Certificates and the Let's Encrypt account. A new volume takes over the owner of this folder.
COPY --from=build --chown=10001:10001 /out/data /data
VOLUME /data
LABEL org.opencontainers.image.title="dnb-gateway" org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Do Not Believe (DNB), the web gateway of the single-server setup: HTTPS on ports 80 and 443, with certificates from Let's Encrypt."
USER 10001:10001
EXPOSE 80 443
ENTRYPOINT ["/dnb-gateway"]
