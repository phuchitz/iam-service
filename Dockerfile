# =============================================================================
# Multi-Stage Dockerfile — Enterprise IAM Service
#
# Stage 1 (build):   Maven build inside a JDK image → produces fat JAR
# Stage 2 (runtime): Minimal JRE image → copies only the JAR
#
# Why multi-stage?
#   - Build tools (Maven, JDK compiler) never ship to production
#   - Final image is ~200 MB instead of ~600 MB
#   - Reduces attack surface significantly
#
# Build:  docker build -t enterprise/iam-service:1.0.0 .
# Run:    docker run -p 8080:8080 --env-file .env enterprise/iam-service:1.0.0
# =============================================================================

# ── Stage 1: Build ────────────────────────────────────────────────────────────
FROM eclipse-temurin:21-jdk-alpine AS build

LABEL maintainer="platform-team@enterprise.com"
LABEL description="Enterprise IAM Service — build stage"

WORKDIR /workspace

# Copy dependency descriptors first — Docker layer caching means Maven
# dependencies are only re-downloaded when pom.xml actually changes.
COPY pom.xml .
RUN --mount=type=cache,target=/root/.m2 \
    mvn dependency:go-offline -B -q

# Copy source and compile
COPY src ./src
RUN --mount=type=cache,target=/root/.m2 \
    mvn clean package -DskipTests -B -q

# ── Stage 2: Runtime ──────────────────────────────────────────────────────────
FROM eclipse-temurin:21-jre-alpine AS runtime

LABEL maintainer="platform-team@enterprise.com"
LABEL description="Enterprise IAM Service — production image"
LABEL version="1.0.0"

# Security: run as non-root user
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

WORKDIR /app

# Copy only the fat JAR from the build stage
COPY --from=build /workspace/target/iam-service-*.jar app.jar

# Pre-create log directory with correct permissions
RUN mkdir -p /app/logs && chown -R appuser:appgroup /app

USER appuser

# JVM tuning for containerised environments:
#   -XX:+UseContainerSupport          → respect cgroup memory limits
#   -XX:MaxRAMPercentage=70.0         → use 70% of container RAM for heap
#   -XX:+UseG1GC                      → G1 GC for balanced throughput/latency
#   -Djava.security.egd                → speed up SecureRandom in containers
ENV JAVA_OPTS="-XX:+UseContainerSupport \
               -XX:MaxRAMPercentage=70.0 \
               -XX:+UseG1GC \
               -Djava.security.egd=file:/dev/./urandom \
               -Dfile.encoding=UTF-8 \
               -Duser.timezone=UTC"

EXPOSE 8080

# Use exec form so the JVM receives OS signals (SIGTERM → graceful shutdown)
ENTRYPOINT ["sh", "-c", "java $JAVA_OPTS -jar app.jar"]
