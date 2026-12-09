FROM rust:1.83 AS build
WORKDIR /src
COPY . .
RUN cargo build --release

# pqshift:expect-next config.docker.base-openssl-old
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y libssl3 ca-certificates
COPY --from=build /src/target/release/gateway /usr/local/bin/gateway
CMD ["gateway"]
