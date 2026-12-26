# The JAR is the same on every architecture: compile once on the build
# platform, so Gradle never runs under QEMU in multi-arch builds.
FROM --platform=$BUILDPLATFORM docker.io/gradle:9.9.3-jdk25 AS build
WORKDIR /workspace
COPY build.gradle settings.gradle ./
COPY gradle ./gradle
COPY src ./src
# The release version (image-release.yml passes it on a vX.Y.Z build).
ARG VERSION=0.0.0-dev
RUN gradle bootJar --no-daemon -PreleaseVersion="$VERSION"
# A throwaway P-256 credential for the AOT training run below; it never
# reaches the final image.
RUN mkdir /training && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /training/key.pem -out /training/cert.pem -days 1 -subj /CN=aot-training

# AOT cache (JEP 483, 514, 515): a training run starts the Spring context and
# exits; the JVM stores the classes it loaded and linked, and the start reads
# them instead of doing that work again. Built per architecture (the cache is
# tied to the JVM and the platform), from the same base image as the final stage.
# The upstream image lags behind Alpine's security fixes (openssl and busybox in
# 2026-12): both stages start from the base with every Alpine package upgraded.
FROM eclipse-temurin:25-jre-alpine AS base
# SoftHSM2: the PKCS#11 token that keeps the credentials' keys (fikua-docs
# ADR 0023), with its library at /usr/lib/softhsm/libsofthsm2.so.
RUN apk upgrade --no-cache && apk add --no-cache softhsm

FROM base AS aot
WORKDIR /app
COPY --from=build /workspace/build/libs/*.jar /tmp/dss.jar
RUN java -Djarmode=tools -jar /tmp/dss.jar extract --destination /app && rm /tmp/dss.jar
COPY --from=build /training /training
# BuildKit traces build steps through OTEL_* variables pointing to its own
# unix socket, which the OpenTelemetry starter refuses: the training run starts
# without any of them (the application's exporters then default to none).
RUN for v in $(env | sed -n 's/^\(OTEL_[A-Z_]*\)=.*/\1/p'); do unset "$v"; done; \
    DSS_USERS_0_CLIENT_ID=training DSS_USERS_0_CLIENT_SECRET=training \
    DSS_USERS_0_CREDENTIALS_0_ID=training DSS_USERS_0_CREDENTIALS_0_PASSWORD=training \
    DSS_USERS_0_CREDENTIALS_0_CERTIFICATE_CERT_PATH=file:/training/cert.pem \
    DSS_USERS_0_CREDENTIALS_0_CERTIFICATE_KEY_PATH=file:/training/key.pem \
    java -XX:+UseSerialGC -XX:+UseCompactObjectHeaders -Xmx320m -XX:AOTCacheOutput=/app/dss.aot -Dspring.context.exit=onRefresh -jar /app/dss.jar

FROM base
# uid/gid 65532, the distroless "nonroot" every Fikua image runs as: the
# platform writes secret files as root:65532 0640 (fikua-docs conv-deployment.md).
RUN addgroup -S -g 65532 nonroot && adduser -S -u 65532 -G nonroot nonroot \
 && install -d -o nonroot -g nonroot -m 0750 /var/lib/dss/trusted-lists \
 && install -d -o nonroot -g nonroot -m 0700 /var/lib/softhsm/tokens
# The local copy of the EU trusted lists (TrustedLists); the deployment mounts a
# volume here so a restart starts from it instead of downloading ~30 MB again.
VOLUME /var/lib/dss/trusted-lists
# The token (SoftHSM2's default folder in /etc/softhsm2.conf): its files are
# the keys, encrypted with a key derived from the user PIN. It goes in the backup.
VOLUME /var/lib/softhsm/tokens
USER nonroot
WORKDIR /app
COPY --from=aot /app /app
EXPOSE 9090
# GET /health (OBS-17, DEP-10) with the image's busybox wget; a 503 fails it.
# Traefik routes only to healthy containers: --start-interval makes a new one
# healthy seconds after it is ready.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s --retries=3 \
    CMD wget -q -O /dev/null "http://127.0.0.1:${SERVER_PORT:-9090}/health" || exit 1
# A JVM that does not match the cache ignores it with a warning and starts as before.
# Heap: a fixed 320 MB, not a share of the container limit, because the JVM keeps
# any heap that a refresh of the EU trusted lists has filled. ~150 MB stay live;
# with 256 MB a load test made three times more full collections. Compact object
# headers (JEP 519) make those objects smaller; the AOT cache needs the same
# setting as its training run. Serial is what the JVM picks with 1 CPU.
ENTRYPOINT ["java", "-XX:+UseSerialGC", "-XX:+UseCompactObjectHeaders", "-Xmx320m", "-XX:AOTCache=/app/dss.aot", "-jar", "/app/dss.jar"]
