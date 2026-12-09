FROM golang:1.22 AS build
# go.mod pins toolchain go1.24.2; let the go command download it.
ENV GOTOOLCHAIN=go1.24.2
WORKDIR /src
COPY . .
RUN go build -o /app ./...

FROM gcr.io/distroless/static
COPY --from=build /app /app
