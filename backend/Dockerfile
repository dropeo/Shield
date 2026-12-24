FROM maven:3.9-eclipse-temurin-25 AS build
WORKDIR /app
COPY pom.xml .
RUN mvn -q dependency:go-offline
COPY src ./src
RUN mvn -q package -DskipTests

FROM eclipse-temurin:25-jre
WORKDIR /app
COPY --from=build /app/target/*.jar app.jar
# Sem privilégios de root dentro do contentor
USER 10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
