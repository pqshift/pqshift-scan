# pqshift:expect-next config.docker.base-openssl-old
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.4
RUN microdnf install -y httpd mod_ssl && microdnf clean all
CMD ["httpd", "-DFOREGROUND"]
