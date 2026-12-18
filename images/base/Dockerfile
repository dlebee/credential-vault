FROM mcr.microsoft.com/azure-cli:latest
RUN az aks install-cli --install-location /usr/local/bin/kubectl --kubelogin-install-location /usr/local/bin/kubelogin >/dev/null 2>&1 \
 && kubectl version --client=true -o yaml | head -3 && kubelogin --version | head -2 && az version -o tsv | head -1
RUN tdnf install -y e2fsprogs ca-certificates tar >/dev/null && tdnf clean all >/dev/null
# GitHub CLI (pinned release, SHA-256 checked; lab e11) and git.
ARG GH_VERSION=2.108.0
ARG GH_SHA256=46bb1b078dc84ce817b6a14dc1eeb3e1d7c7e6c16f61a84b73ed8a2f4466df02
RUN curl -fsSL "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_arm64.tar.gz" -o /tmp/gh.tgz \
 && echo "${GH_SHA256}  /tmp/gh.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gh.tgz -C /tmp \
 && install -m 0755 /tmp/gh_${GH_VERSION}_linux_arm64/bin/gh /usr/local/bin/gh \
 && rm -rf /tmp/gh.tgz /tmp/gh_${GH_VERSION}_linux_arm64 \
 && gh --version
RUN tdnf install -y git >/dev/null && tdnf clean all >/dev/null && git --version
# DigitalOcean CLI (pinned release, SHA-256 from the release's checksum file).
ARG DOCTL_VERSION=2.19.0
ARG DOCTL_SHA256=5c3ed193c8ad4ac85f6e80de1b756511183ea6e0a7f8af66dbfc1465c911c162
RUN curl -fsSL "https://github.com/digitalocean/doctl/releases/download/v${DOCTL_VERSION}/doctl-${DOCTL_VERSION}-linux-arm64.tar.gz" -o /tmp/doctl.tgz \
 && echo "${DOCTL_SHA256}  /tmp/doctl.tgz" | sha256sum -c - \
 && tar -xzf /tmp/doctl.tgz -C /usr/local/bin doctl \
 && rm -f /tmp/doctl.tgz \
 && doctl version
