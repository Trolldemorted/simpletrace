# The tools and the agent skill, to be copied into other images:
#
#   COPY --from=ghcr.io/trolldemorted/simpletrace:latest /simpletrace /simpletrace-diff /usr/local/bin/
#   COPY --from=ghcr.io/trolldemorted/simpletrace:latest /SKILL/ /root/.claude/skills/simpletrace/

# Debian's glibc is older than that of current Ubuntu releases, so the binaries run there, too.
FROM rust:1.100.0-bookworm AS build
WORKDIR /build

# The dependencies, with empty crates in place of ours. This layer is only
# rebuilt if a manifest or the lock file changes.
COPY Cargo.toml Cargo.lock ./
COPY crates/simpletrace/Cargo.toml crates/simpletrace/
COPY crates/simpletrace-common/Cargo.toml crates/simpletrace-common/
COPY crates/simpletrace-diff/Cargo.toml crates/simpletrace-diff/
RUN mkdir crates/simpletrace/src crates/simpletrace-common/src crates/simpletrace-diff/src \
 && touch crates/simpletrace-common/src/lib.rs \
 && echo 'fn main() {}' | tee crates/simpletrace/src/main.rs >crates/simpletrace-diff/src/main.rs \
 && cargo build --release --locked

COPY crates crates
# cargo goes by modification times, and the checkout may be older than the layer above.
RUN find crates -name '*.rs' -exec touch {} + \
 && cargo build --release --locked


FROM debian:bookworm-slim
COPY --from=build /build/target/release/simpletrace /build/target/release/simpletrace-diff /
# The skill that teaches an agent to use the tools: /SKILL/SKILL.md
COPY .claude/skills/simpletrace /SKILL/
ENTRYPOINT ["/simpletrace"]
