FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /bree-egress ./cmd/bree-egress && \
    CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /bree-gitgw ./cmd/bree-gitgw && \
    CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /bree-router-bridge ./cmd/bree-router-bridge

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /bree-egress /bree-egress
COPY --from=build /bree-gitgw /bree-gitgw
COPY --from=build /bree-router-bridge /bree-router-bridge
ENTRYPOINT ["/bree-egress"]
