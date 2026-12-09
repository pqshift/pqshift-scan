FROM gradle:8.10-jdk17 AS build
COPY . /home/gradle/src
WORKDIR /home/gradle/src
RUN gradle bootJar --no-daemon

# pqshift:expect-next config.docker.java-runtime-old
FROM gcr.io/distroless/java17-debian12
COPY --from=build /home/gradle/src/build/libs/*.jar /app.jar
CMD ["/app.jar"]
