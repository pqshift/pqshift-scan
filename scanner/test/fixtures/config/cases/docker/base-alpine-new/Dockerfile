FROM alpine:3.22
RUN apk add --no-cache haproxy
COPY haproxy.cfg /etc/haproxy/haproxy.cfg
CMD ["haproxy", "-f", "/etc/haproxy/haproxy.cfg"]
