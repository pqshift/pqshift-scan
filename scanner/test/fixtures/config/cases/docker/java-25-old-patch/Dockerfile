# pqshift:expect-next config.docker.java-runtime-old
FROM eclipse-temurin:25.0.1_8-jre-alpine
COPY target/app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
