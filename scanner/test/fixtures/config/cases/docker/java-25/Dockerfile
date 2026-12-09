# JDK 25 floating tag = latest 25.0.x, which has the JEP 527 backport (25.0.5+).
FROM eclipse-temurin:25-jre-noble
COPY target/app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
