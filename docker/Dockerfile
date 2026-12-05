# syntax=docker/dockerfile:1.6
# Targets:
#   slim  - review + ECR scan (git, ripgrep). Small, fast to pull.
#   full  - adds JDK 17 + Maven + Gradle, Node 20 (npm/pnpm/yarn via corepack), poetry, uv and Trivy so the
#           fix job can regenerate lockfiles, run builds/tests and scan images locally with zero setup.
# Build:  docker build -f docker/Dockerfile --target full -t mrsentry:full .
ARG PYTHON_VERSION=3.12

FROM python:${PYTHON_VERSION}-slim-bookworm AS base
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ripgrep ca-certificates curl openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system safe.directory '*'
WORKDIR /opt/mrsentry
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install . && mrsentry version
# GitLab runners clone as root into the build dir; keeping root avoids permission issues in CI checkouts.
WORKDIR /work
ENTRYPOINT []
CMD ["mrsentry", "--help"]

FROM base AS slim

FROM base AS full
ARG MAVEN_VERSION=3.9.9
ARG GRADLE_VERSION=8.10.2
ARG NODE_MAJOR=20
ARG TRIVY_VERSION=0.76.1
RUN apt-get update \
 && apt-get install -y --no-install-recommends default-jdk-headless unzip gnupg xz-utils \
 && curl -fsSL https://deb.nodesource.com/setup_${NODE_MAJOR}.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && corepack enable && corepack prepare pnpm@9 --activate && corepack prepare yarn@1.22.22 --activate \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/apache-maven-${MAVEN_VERSION}-bin.tar.gz \
      | tar -xz -C /opt && ln -s /opt/apache-maven-${MAVEN_VERSION}/bin/mvn /usr/local/bin/mvn && mvn -v
RUN curl -fsSL -o /tmp/gradle.zip https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip \
 && unzip -q /tmp/gradle.zip -d /opt && rm /tmp/gradle.zip \
 && ln -s /opt/gradle-${GRADLE_VERSION}/bin/gradle /usr/local/bin/gradle && gradle -v
RUN case "$(dpkg --print-architecture)" in amd64) T=64bit;; arm64) T=ARM64;; *) echo "unsupported arch"; exit 1;; esac \
 && curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${T}.tar.gz" \
      | tar -xz -C /usr/local/bin trivy && trivy --version
# OSV-Scanner (source/lockfile scanning for `mrsentry scan --source-scan`). Hashes are for v2.7.1; update with the version
# (src/mrsentry/scanners.py pins the same values).
ARG OSV_SCANNER_VERSION=2.7.1
RUN case "$(dpkg --print-architecture)" in \
      amd64) A=amd64; H=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8;; \
      arm64) A=arm64; H=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81;; \
      *) echo "unsupported arch"; exit 1;; esac \
 && curl -fsSL -o /usr/local/bin/osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${A}" \
 && echo "${H}  /usr/local/bin/osv-scanner" | sha256sum -c - && chmod +x /usr/local/bin/osv-scanner && osv-scanner --version
RUN pip install poetry uv && node -v && pnpm -v && yarn -v && poetry --version && uv --version
ENV JAVA_HOME=/usr/lib/jvm/default-java
