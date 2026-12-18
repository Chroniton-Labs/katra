# Katra's container image: one static binary on distroless, non-root, no shell.
# Base images are pinned by digest; bump them deliberately.
FROM docker.io/library/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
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
