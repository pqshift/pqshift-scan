FROM golang@sha256:4a3c2bcd243d3dbb7b15237eecb0792db3614900037998c2cd6a579c46888c1e AS deps
RUN go version

FROM golang:latest AS build
COPY . .
RUN go build -o /app .

FROM golang:alpine AS lint
RUN go vet ./...

FROM gcr.io/distroless/base-debian12
COPY --from=build /app /app
