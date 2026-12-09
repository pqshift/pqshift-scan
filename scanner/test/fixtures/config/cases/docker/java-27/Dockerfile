FROM eclipse-temurin:27-jdk AS build
COPY . /src
RUN cd /src && ./mvnw -q package

FROM eclipse-temurin:27-jre-noble
COPY --from=build /src/target/app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
