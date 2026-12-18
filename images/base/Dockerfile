# The vault's read-only base (lab e14): Azure Linux 3 with only what the
# agent and git need. Plugin tools (az, kubectl, kubelogin, gh, doctl,
# linode-cli) are not here: the engine downloads them on the Mac and installs
# them onto each vault's encrypted disk when you add the plugin.
#   bash coreutils e2fsprogs   the agent: shell service, mkfs of a new data disk
#   sed findutils              the shell's command log (bashrc) and scripts
#   tar gzip unzip libarchive  unpacking (bsdtar reads the az RPM's zstd payload)
#   git                        stays in the base; it pulls in python3 (venv,
#                              ensurepip) and perl, which the Python plugins reuse
#   curl ca-certificates       TLS roots for the tools, curl for checks in the shell
FROM mcr.microsoft.com/azurelinux/base/core:3.0 AS b
RUN mkdir /r && tdnf install -y -q --installroot /r --releasever 3.0 --setopt=tsflags=nodocs \
      filesystem bash coreutils sed findutils ca-certificates curl tar gzip unzip libarchive git e2fsprogs \
 && rm -rf /r/var/cache/tdnf /r/var/lib/rpm /r/usr/share/locale /r/usr/share/man /r/usr/share/doc /r/usr/share/info
FROM scratch
COPY --from=b /r/ /
RUN git --version && python3 -c 'import venv, ensurepip' && bsdtar --version >/dev/null && sed --version >/dev/null && find --version >/dev/null
