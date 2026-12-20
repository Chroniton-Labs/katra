# Katra's container image: one static binary on distroless, non-root, no shell.
# Base images are pinned by digest; bump them deliberately.
# The web apps (login and console), embedded by the Go build below.
FROM docker.io/library/node:26.15.1-trixie-slim@sha256:733cc443cf6497f7bbaa3e522c0367f36a806b53713eae68cbc28bfbc5e8849b AS web
RUN npm install --global pnpm@12.30.1
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM docker.io/library/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/chroniton-labs/katra/internal/version.Version=$VERSION" \
      -o /out/katra ./cmd/katra

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/katra /katra
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/katra"]
CMD ["serve"]
