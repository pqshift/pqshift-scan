# pqshift:expect-next config.docker.go-runtime-old
from --platform=linux/amd64 \
     golang:1.20.14 \
     as build
run go build -o /app .
from gcr.io/distroless/static:nonroot
copy --from=build /app /app
