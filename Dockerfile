FROM alpine:latest AS build

COPY main.c /src/main.c

RUN set -eu; \
    apk add --no-cache gcc musl-dev; \
    mkdir -p /out; \
    gcc -std=c11 -Wall -Wextra -Werror -pedantic -Os -static -s -o /out/mini-pong-204 /src/main.c

FROM scratch AS final

COPY --from=build /out/mini-pong-204 /mini-pong-204

ENTRYPOINT ["/mini-pong-204"]
CMD ["0.0.0.0", "8080"]
