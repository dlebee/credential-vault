FROM mcr.microsoft.com/azure-cli:latest
RUN az aks install-cli --install-location /usr/local/bin/kubectl --kubelogin-install-location /usr/local/bin/kubelogin >/dev/null 2>&1 \
 && kubectl version --client=true -o yaml | head -3 && kubelogin --version | head -2 && az version -o tsv | head -1
RUN tdnf install -y e2fsprogs ca-certificates tar >/dev/null && tdnf clean all >/dev/null
