FROM maven:3.9.6-eclipse-temurin-17 AS build
WORKDIR /app
COPY pom.xml .
COPY src ./src
RUN mvn clean package -DskipTests

FROM eclipse-temurin:17-jre-alpine
WORKDIR /app

# --- FIX: Update Alpine packages to patch OpenSSL CVEs ---
RUN apk update && apk upgrade --no-cache
# ---------------------------------------------------------

COPY --from=build /app/target/*.jar app.jar

# --- FIX: Create a non-root user for Hadolint security ---
RUN addgroup -S spring && adduser -S spring -G spring
USER spring:spring
# ---------------------------------------------------------

EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]