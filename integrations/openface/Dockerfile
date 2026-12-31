FROM alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates socat
COPY --chmod=755 openface /usr/local/bin/openface
COPY --chmod=755 sign /usr/local/bin/sign
RUN chmod 0555 /usr/local/bin/sign /usr/local/bin/openface
USER 10001:10001
ENTRYPOINT ["openface", "co-sign"]
