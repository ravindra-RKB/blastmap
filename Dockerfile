# The BlastMap image. It runs the server, the worker and the npm sandbox.
#   docker build -t blastmap:local .
FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/.npmrc ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web ./
RUN npm run --silent build

FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/webui/dist internal/webui/dist
ARG VERSION=dev TARGETOS TARGETARCH
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH
RUN mkdir -p /out/empty && go build -trimpath -ldflags "-s -w -X blastmap/internal/cli.Version=$VERSION" -o /out/ ./cmd/blastmap ./cmd/fakegithub

# Only for "docker compose --profile demo": a made-up GitHub with test data.
FROM scratch AS fakegithub
COPY --from=build /out/fakegithub /fakegithub
COPY LICENSE THIRD_PARTY_NOTICES.txt /licenses/
COPY --from=build --chown=65534:65534 /out/empty /demo
USER 65534:65534
ENTRYPOINT ["/fakegithub"]

# No shell, no package manager, no root.
FROM scratch AS blastmap
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/blastmap /blastmap
COPY LICENSE THIRD_PARTY_NOTICES.txt /licenses/
USER 65534:65534
ENTRYPOINT ["/blastmap"]
