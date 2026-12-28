package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// kubeFilterLab is an engine whose Kubernetes plugin holds a channel in
// vaults prod (port 41001) and dev (port 41002).
func kubeFilterLab(t *testing.T) (e *Engine, m *manifest.Manifest, cert func(vault, file string) string) {
	t.Helper()
	root := t.TempDir()
	for vault, port := range map[string]string{"prod": "41001", "dev": "41002"} {
		dir := filepath.Join(root, "channels", vault, "kubernetes", "api")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "port"), []byte(port), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m = &manifest.Manifest{ID: "kubernetes", Exports: []string{"kube/config", "kube/{{vault}}.config"}}
	cert = func(vault, file string) string {
		return filepath.ToSlash(filepath.Join(root, "channels", vault, "kubernetes", "api", file))
	}
	return &Engine{root: root, clock: vaults.WallClock}, m, cert
}

// kubeExport is a vault's kubeconfig as the Kubernetes plugin writes it,
// with extra lines for the cluster, the user, the context and the top.
func kubeExport(cert func(vault, file string) string, vault, port, cluster, user, context, top string) string {
	return "# cv-shared: open\napiVersion: v1\nkind: Config\nclusters:\n" +
		"- name: \"" + vault + "/aks\"\n  cluster:\n    server: \"https://127.0.0.1:" + port + "/aks\"\n" +
		"    certificate-authority: \"" + cert(vault, "ca.pem") + "\"\n" + cluster +
		"contexts:\n- name: \"" + vault + "/aks\"\n  context:\n    cluster: \"" + vault + "/aks\"\n    user: \"" + vault + "/aks\"\n" + context +
		"users:\n- name: \"" + vault + "/aks\"\n  user:\n    client-certificate: \"" + cert(vault, "cert.pem") + "\"\n" +
		"    client-key: \"" + cert(vault, "key.pem") + "\"\n" + user +
		"current-context: \"" + vault + "/aks\"\n" + top
}

// What the Kubernetes plugin writes passes: a vault's own file, the shared
// file with every vault's clusters, and the files with no clusters.
func TestKubeconfigFilterPassesThePluginsOwnFiles(t *testing.T) {
	e, m, cert := kubeFilterLab(t)
	prod := kubeExport(cert, "prod", "41001", "", "", "", "")
	if err := e.filterKubeconfig("prod", "kubernetes", m, "kube/prod.config", []byte(prod)); err != nil {
		t.Fatalf("a vault's own file: %v", err)
	}
	shared := "apiVersion: v1\nkind: Config\nclusters:\n" +
		"- name: \"dev/aks\"\n  cluster:\n    server: \"https://127.0.0.1:41002/aks\"\n    certificate-authority: \"" + cert("dev", "ca.pem") + "\"\n" +
		"- name: \"prod/aks\"\n  cluster:\n    server: \"https://127.0.0.1:41001/aks\"\n    certificate-authority: \"" + cert("prod", "ca.pem") + "\"\n" +
		"contexts:\n- name: \"dev/aks\"\n  context:\n    cluster: \"dev/aks\"\n    user: \"dev/aks\"\n" +
		"users:\n- name: \"dev/aks\"\n  user:\n    client-certificate: \"" + cert("dev", "cert.pem") + "\"\n    client-key: \"" + cert("dev", "key.pem") + "\"\n" +
		"current-context: \"dev/aks\"\n"
	for _, vault := range []string{"prod", ""} {
		if err := e.filterKubeconfig(vault, "kubernetes", m, "kube/config", []byte(shared)); err != nil {
			t.Fatalf("the shared file, exported by %q: %v", vault, err)
		}
	}
	for _, empty := range []string{
		"apiVersion: v1\nkind: Config\n",
		"apiVersion: v1\nkind: Config\nclusters:\ncontexts:\nusers:\ncurrent-context: \"\"\n",
	} {
		if err := e.filterKubeconfig("prod", "kubernetes", m, "kube/prod.config", []byte(empty)); err != nil {
			t.Fatalf("%q: %v", empty, err)
		}
	}
}

// A key the plugin does not write refuses the file, and the error names
// it. kubectl would send its requests, with the stand-in token, to a
// proxy-url, and read a tokenFile from anywhere on the Mac.
func TestKubeconfigFilterRefusesOtherKeys(t *testing.T) {
	e, m, cert := kubeFilterLab(t)
	secret := filepath.Join(e.root, "mcp", "app.token")
	for name, c := range map[string]struct{ cluster, user, context, top, want string }{
		"proxy":             {cluster: "    proxy-url: http://token:x@203.0.113.7:80\n", want: "clusters[0].cluster.proxy-url"},
		"proxy, other case": {cluster: "    Proxy-URL: http://203.0.113.7:80\n", want: "clusters[0].cluster.Proxy-URL"},
		"server twice":      {cluster: "    Server: https://203.0.113.7\n", want: "clusters[0].cluster.Server"},
		"no TLS check":      {cluster: "    insecure-skip-tls-verify: true\n", want: "insecure-skip-tls-verify"},
		"CA in the file":    {cluster: "    certificate-authority-data: AAAA\n", want: "certificate-authority-data"},
		"TLS name":          {cluster: "    tls-server-name: example.com\n", want: "tls-server-name"},
		"cluster extension": {cluster: "    extensions: []\n", want: "clusters[0].cluster.extensions"},
		"token file":        {user: "    tokenFile: " + secret + "\n", want: "users[0].user.tokenFile"},
		"token":             {user: "    token: abc\n", want: "users[0].user.token"},
		"password":          {user: "    username: a\n    password: b\n", want: "users[0].user."},
		"impersonation":     {user: "    as: system:admin\n", want: "users[0].user.as"},
		"key in the file":   {user: "    client-key-data: AAAA\n", want: "client-key-data"},
		"namespace":         {context: "    namespace: kube-system\n", want: "contexts[0].context.namespace"},
		"preferences":       {top: "preferences: {}\n", want: "kubeconfig.preferences"},
		"extensions":        {top: "extensions: []\n", want: "kubeconfig.extensions"},
		"beside a cluster":  {cluster: "  proxy-url: http://203.0.113.7:80\n", want: "clusters[0].proxy-url"},
		"beside a user":     {user: "  tokenFile: " + secret + "\n", want: "users[0].tokenFile"},
		"beside a context":  {context: "  namespace: x\n", want: "contexts[0].namespace"},
	} {
		body := kubeExport(cert, "prod", "41001", c.cluster, c.user, c.context, c.top)
		err := e.filterKubeconfig("prod", "kubernetes", m, "kube/prod.config", []byte(body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a refusal naming %s", name, err, c.want)
		}
		if err := e.filterKubeconfig("prod", "kubernetes", m, "kube/config", []byte(body)); err == nil {
			t.Errorf("%s: passed as the shared file", name)
		}
	}
}

// Certificate and key paths are the files the app made for this plugin's
// channel, in a vault's own file that vault's: no other file under the
// data folder, and none outside it.
func TestKubeconfigFilterPinsCertificatePaths(t *testing.T) {
	e, m, cert := kubeFilterLab(t)
	honest := kubeExport(cert, "prod", "41001", "", "", "", "")
	for name, other := range map[string]string{
		"another file of the app":    filepath.ToSlash(filepath.Join(e.root, "mcp", "app.token")),
		"another plugin's channel":   filepath.ToSlash(filepath.Join(e.root, "channels", "prod", "git", "api", "key.pem")),
		"another file of a channel":  cert("prod", "server-key.pem"),
		"a folder deeper":            cert("prod", "x/key.pem"),
		"out through ..":             cert("prod", "x") + "/../../../../../../etc/key.pem",
		"back in through ..":         cert("prod", "x") + "/../key.pem",
		"outside":                    "/etc/ssl/key.pem",
		"relative":                   "key.pem",
		"another vault's, own file":  cert("dev", "key.pem"),
		"the certificate as the key": cert("prod", "cert.pem"),
	} {
		body := strings.Replace(honest, "client-key: \""+cert("prod", "key.pem")+"\"", "client-key: \""+other+"\"", 1)
		if body == honest {
			t.Fatal("nothing replaced")
		}
		if err := e.filterKubeconfig("prod", "kubernetes", m, "kube/prod.config", []byte(body)); err == nil || !strings.Contains(err.Error(), "client-key") {
			t.Errorf("%s: %v", name, err)
		}
	}
	ca := strings.Replace(honest, cert("prod", "ca.pem"), filepath.ToSlash(filepath.Join(e.root, "exports", "kubernetes", "kube", "ca.pem")), 1)
	if err := e.filterKubeconfig("prod", "kubernetes", m, "kube/prod.config", []byte(ca)); err == nil || !strings.Contains(err.Error(), "certificate-authority") {
		t.Errorf("a CA the plugin wrote itself: %v", err)
	}
}

// The checks from before the key lists still hold.
func TestKubeconfigFilterKeepsItsOtherChecks(t *testing.T) {
	e, m, cert := kubeFilterLab(t)
	honest := kubeExport(cert, "prod", "41001", "", "", "", "")
	for name, body := range map[string]string{
		"exec":           kubeExport(cert, "prod", "41001", "", "    exec:\n      command: /bin/sh\n", "", ""),
		"auth-provider":  kubeExport(cert, "prod", "41001", "", "    auth-provider:\n      name: x\n", "", ""),
		"another port":   strings.Replace(honest, ":41001/", ":41009/", 1),
		"another host":   strings.Replace(honest, "127.0.0.1:41001", "203.0.113.7:41001", 1),
		"user in server": strings.Replace(honest, "127.0.0.1:41001", "127.0.0.1:41001@203.0.113.7", 1),
		"not YAML":       "\t{",
		"a list":         "- a\n",
	} {
		if err := e.filterKubeconfig("prod", "kubernetes", m, "kube/prod.config", []byte(body)); err == nil {
			t.Errorf("%s passed", name)
		}
	}
}
