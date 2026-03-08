# Java + Maven + SBOM/VEX + security scanners container

############################
# Builder stage
############################
FROM ghcr.io/astral-sh/uv:latest AS uv

FROM ubuntu:24.04 AS builder

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ARG DEBIAN_FRONTEND=noninteractive

# ---- Versions ----
ARG NODE_VERSION="25.8.0"
ARG NODE_SHA256=024740906d9af0b9c9fe1a2843447c9eae5dc8cb44d2c5391c2bdf2afccb2bf1
ARG SYFT_VERSION="v1.42.1"
ARG GRYPE_VERSION="v0.109.0"
ARG TRIVY_VERSION="v0.69.3"
ARG OSV_SCANNER_VERSION="v2.3.3"
ARG VEXCTL_VERSION="v0.4.1"
ARG CDX_EV_VERSION="v0.30.6"
ARG CDXGEN_VERSION="12.1.1"
ARG BOGROD_VERSION="0.4.3"
ARG SYFT_SHA256=dfc9ac5fffa8fea95b4f84b427e200dbb2bd9bd0bbf2760d1a9369715b60a91d
ARG GRYPE_SHA256=c6b58fc8eea0607af6374e88781bfeb5192b0db79d639693cc924925efe22253
ARG TRIVY_SHA256=7e3924a974e912e57b4a99f65ece7931f8079584dae12eb7845024f97087bdfd
ARG OSV_SCANNER_SHA256=0a503893df39863edc65edef01fd6d82b45c6e47fa9132538593d5a2d33f2616
ARG VEXCTL_SHA256=1fa77a4dfb800aea1a6ae6b0aacf435be3e07127e8acf765b304f0438d9918fd

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl tar xz-utils \
    libatomic1 \
    build-essential \
    pkg-config \
    libicu-dev \
    icu-devtools \
 && rm -rf /var/lib/apt/lists/*


# uv (and uvx) for isolated Python tool installs
COPY --from=uv /uv /uvx /usr/local/bin/

RUN mkdir -p /opt/bin /opt/node /opt/uv /tmp/dl

# Keep uv-managed state in paths that can be copied to the runtime stage
ENV UV_PYTHON_INSTALL_DIR=/opt/uv/python \
    UV_TOOL_DIR=/opt/uv/tools \
    UV_TOOL_BIN_DIR=/opt/bin

ENV PATH="/opt/bin:${PATH}"

# ---- secure fetch helper ----
RUN cat >/usr/local/bin/fetch_and_check <<'EOF' \
 && chmod +x /usr/local/bin/fetch_and_check
#!/usr/bin/env bash
set -euo pipefail
url="$1"
out="$2"
sha="$3"
if [[ -z "$sha" ]]; then
  echo "Missing sha256 for $url"
  exit 1
fi
curl -fsSL "$url" -o "$out"
echo "$sha  $out" | sha256sum -c -
EOF

############################
# Install Node (official tarball)
############################
RUN arch="$(dpkg --print-architecture)" \
 && case "${arch}" in \
      amd64) node_arch="x64" ;; \
      arm64) node_arch="arm64" ;; \
      *) echo "Unsupported arch: ${arch}" && exit 1 ;; \
    esac \
 && fetch_and_check \
    "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${node_arch}.tar.xz" \
    "/tmp/node.tar.xz" \
    "${NODE_SHA256}" \
&& tar -xJf /tmp/node.tar.xz -C /opt/node --strip-components=1 \
 && rm -f /tmp/node.tar.xz

ENV PATH="/opt/node/bin:${PATH}"

############################
# Install cdxgen
############################
RUN npm install -g "@cyclonedx/cdxgen@${CDXGEN_VERSION}" \
 && npm cache clean --force \
 && cp -a "$(npm root -g)" /opt/node/node_modules \
 && cp -a "$(command -v cdxgen)" /opt/bin/cdxgen

############################
# syft
############################
RUN arch="$(dpkg --print-architecture)" \
 && case "${arch}" in amd64) a="amd64";; arm64) a="arm64";; *) exit 1;; esac \
 && fetch_and_check \
    "https://github.com/anchore/syft/releases/download/${SYFT_VERSION}/syft_${SYFT_VERSION#v}_linux_${a}.tar.gz" \
    "/tmp/dl/syft.tgz" \
    "${SYFT_SHA256}" \
 && tar -xzf /tmp/dl/syft.tgz -C /opt/bin syft

############################
# grype
############################
RUN arch="$(dpkg --print-architecture)" \
 && case "${arch}" in amd64) a="amd64";; arm64) a="arm64";; *) exit 1;; esac \
 && fetch_and_check \
    "https://github.com/anchore/grype/releases/download/${GRYPE_VERSION}/grype_${GRYPE_VERSION#v}_linux_${a}.tar.gz" \
    "/tmp/dl/grype.tgz" \
    "${GRYPE_SHA256}" \
 && tar -xzf /tmp/dl/grype.tgz -C /opt/bin grype

############################
# trivy
############################
RUN arch="$(dpkg --print-architecture)" \
 && case "${arch}" in amd64) a="64bit";; arm64) a="ARM64";; *) exit 1;; esac \
 && fetch_and_check \
    "https://github.com/aquasecurity/trivy/releases/download/${TRIVY_VERSION}/trivy_${TRIVY_VERSION#v}_Linux-${a}.tar.gz" \
    "/tmp/dl/trivy.tgz" \
    "${TRIVY_SHA256}" \
 && tar -xzf /tmp/dl/trivy.tgz -C /opt/bin trivy

############################
# osv-scanner
############################
RUN arch="$(dpkg --print-architecture)" \
 && case "${arch}" in amd64) a="linux_amd64";; arm64) a="linux_arm64";; *) exit 1;; esac \
 && fetch_and_check \
    "https://github.com/google/osv-scanner/releases/download/${OSV_SCANNER_VERSION}/osv-scanner_${a}" \
    "/opt/bin/osv-scanner" \
    "${OSV_SCANNER_SHA256}" \
 && chmod +x /opt/bin/osv-scanner

############################
# vexctl
############################
RUN arch="$(dpkg --print-architecture)" \
 && case "${arch}" in amd64) a="linux-amd64";; arm64) a="linux-arm64";; *) exit 1;; esac \
 && fetch_and_check \
    "https://github.com/openvex/vexctl/releases/download/${VEXCTL_VERSION}/vexctl-${a}" \
    "/tmp/dl/vexctl" \
    "${VEXCTL_SHA256}" \
 && cp /tmp/dl/vexctl /opt/bin/vexctl


############################
# Python tools: bogrod + cdx-ev (cyclonedx-editor-validator)
############################
RUN uv python install 3.9 3.11 \
 && uv tool install --python 3.9  "bogrod==${BOGROD_VERSION}" \
 && uv tool install --python 3.11 "cyclonedx-editor-validator==${CDX_EV_VERSION}"


############################
# Runtime stage
############################
FROM ubuntu:24.04

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ARG DEBIAN_FRONTEND=noninteractive

ARG JAVA_PACKAGE="openjdk-21-jdk"
ARG MAVEN_PACKAGE="maven"

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    ${JAVA_PACKAGE} \
    ${MAVEN_PACKAGE} \
    libatomic1 \
    python3 \
 && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 10001 app \
 && mkdir -p /opt/bin /opt/node /opt/uv /work \
 && chown -R app:app /opt /work

COPY --from=builder /opt/bin/ /opt/bin/
COPY --from=builder /opt/node/ /opt/node/
COPY --from=builder /opt/uv/ /opt/uv/

ENV UV_PYTHON_INSTALL_DIR=/opt/uv/python \
    UV_TOOL_DIR=/opt/uv/tools \
    UV_TOOL_BIN_DIR=/opt/bin \
    PATH="/opt/bin:/opt/node/bin:${PATH}"
WORKDIR /work
USER app

CMD ["bash","-lc","java -version && mvn -version && syft version && grype version && trivy --version && osv-scanner --version && cdxgen --version && cyclonedx-editor-validator --version && bogrod --version && vexctl version"]
