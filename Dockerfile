FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NODE_ENV=production

# Minimal runtime dependencies only — no ssh-client, no netcat, no compilers
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        jq \
        nodejs \
        npm \
        python3 \
    && rm -rf /var/lib/apt/lists/*

# Install Claude Code CLI globally
RUN npm install -g @anthropic-ai/claude-code \
    && npm cache clean --force

# Dedicated unprivileged user (UID 10001) with no login shell
RUN groupadd -g 10001 sandbox \
    && useradd -u 10001 -g sandbox -d /home/sandbox -m -s /usr/sbin/nologin sandbox \
    && mkdir -p /workspace/input /workspace/output \
    && chown -R sandbox:sandbox /workspace /home/sandbox

USER sandbox
WORKDIR /workspace

ENTRYPOINT ["claude"]
