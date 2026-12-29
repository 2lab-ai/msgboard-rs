# A Space receives the source embedded in the binary invoking deploy-space.
FROM rust:1-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN find assets -type f -name '*.b64' -exec sh -c 'for f; do base64 -d "$f" > "${f%.b64}" || exit 1; rm "$f"; done' sh {} +
RUN cargo build --locked --release --features hub --bin msgboard --bin loadtest

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3t64 libstdc++6 && rm -rf /var/lib/apt/lists/* && useradd -m -u 1000 user
COPY --from=build /app/target/release/msgboard /app/target/release/loadtest /usr/local/bin/
USER user
WORKDIR /home/user
ENV MSGBOARD_DATA_DIR=/home/user/board-data
EXPOSE 7860
CMD ["msgboard", "space"]
