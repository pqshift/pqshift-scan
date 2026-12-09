FROM golang:1.24.3-bookworm AS build
WORKDIR /src
COPY . .
RUN go build -o /bin/app ./cmd/app

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /bin/app /usr/local/bin/app
CMD ["app"]
