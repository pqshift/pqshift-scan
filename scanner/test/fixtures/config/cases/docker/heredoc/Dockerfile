FROM golang:1.24 AS build
RUN <<EOF
cat > /tmp/notes.txt
FROM golang:1.20 was the old image
EOF
RUN go build -o /app .
FROM gcr.io/distroless/static
COPY --from=build /app /app
