FROM golang:1.25 AS build

WORKDIR /src/prototype/src/proposed_bpf/agent

COPY src/proposed_bpf/agent/go.mod src/proposed_bpf/agent/go.sum ./
RUN go mod download

COPY src/proposed_bpf/agent ./

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/agent .

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/agent /agent

ENTRYPOINT ["/agent"]
