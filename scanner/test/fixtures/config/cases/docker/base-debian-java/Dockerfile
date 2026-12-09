# JDK installed from the distro: JSSE does its own TLS, so the OS OpenSSL is irrelevant.
FROM debian:12
RUN apt-get update && apt-get install -y openjdk-17-jre-headless
COPY app.jar /app.jar
CMD ["java", "-jar", "/app.jar"]
