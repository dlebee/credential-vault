package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kubedFile is a vault's file as every released Kubernetes plugin writes it.
func kubedFile(cert func(vault, file string) string, state, vault, port string, names ...string) string {
	q := func(path string) string { // plain unless YAML needs quotes, as kubed does
		if strings.Contains(path, ":") {
			return `"` + path + `"`
		}
		return path
	}
	var clusters, contexts, users strings.Builder
	for _, n := range names {
		id := vault + "/" + n
		clusters.WriteString("- name: " + id + "\n  cluster:\n    server: \"https://127.0.0.1:" + port + "/" + n + "\"\n" +
			"    certificate-authority: " + q(cert(vault, "ca.pem")) + "\n")
		contexts.WriteString("- name: " + id + "\n  context:\n    cluster: " + id + "\n    user: " + id + "\n")
		users.WriteString("- name: " + id + "\n  user:\n    client-certificate: " + q(cert(vault, "cert.pem")) + "\n" +
			"    client-key: " + q(cert(vault, "key.pem")) + "\n")
	}
	current := `""`
	if len(names) > 0 {
		current = vault + "/" + names[0]
	}
	head := ""
	if state != "" {
		head = "# cv-shared: " + state + "\n"
	}
	return head + "apiVersion: v1\nkind: Config\nclusters:\n" + clusters.String() + "contexts:\n" + contexts.String() +
		"users:\n" + users.String() + "current-context: " + current + "\n"
}

// joinKube is what the released plugins' merge makes of vaults' files: each
// list in the order given, and the first file's current context.
func joinKube(files ...string) string {
	parts := map[string]string{}
	for _, f := range files {
		_, rest, _ := strings.Cut(f, "clusters:\n")
		clusters, rest, _ := strings.Cut(rest, "contexts:\n")
		contexts, rest, _ := strings.Cut(rest, "users:\n")
		users, current, _ := strings.Cut(rest, "current-context: ")
		parts["clusters"] += clusters
		parts["contexts"] += contexts
		parts["users"] += users
		if parts["current"] == "" {
			parts["current"] = "current-context: " + current
		}
	}
	return "apiVersion: v1\nkind: Config\nclusters:\n" + parts["clusters"] + "contexts:\n" + parts["contexts"] +
		"users:\n" + parts["users"] + parts["current"]
}

// The shared kubeconfig is byte for byte what the plugin's own merge made:
// the vaults by name, the first one's current context, and nothing of a
// vault that is locked or switched off.
func TestSharedKubeconfigIsWhatThePluginMade(t *testing.T) {
	e, m, cert := kubeFilterLab(t)
	prod := kubedFile(cert, "open", "prod", "41001", "aks-prod", "eu.west_1")
	dev := kubedFile(cert, "open", "dev", "41002", "lab", "lab-2")
	noMarker := kubedFile(cert, "", "dev", "41002", "lab")
	none := kubedFile(cert, "open", "dev", "41002")
	for name, c := range map[string]struct {
		prod, dev, want string
	}{
		"two vaults":            {prod, dev, joinKube(dev, prod)},
		"dev is locked":         {prod, kubedFile(cert, "locked", "dev", "41002", "lab"), joinKube(prod)},
		"dev is switched off":   {prod, kubedFile(cert, "off", "dev", "41002", "lab"), joinKube(prod)},
		"a file with no marker": {prod, noMarker, joinKube(noMarker, prod)},
		"dev has no clusters":   {prod, none, joinKube(none, prod)},
		"every vault is locked": {kubedFile(cert, "locked", "prod", "41001", "a"), kubedFile(cert, "locked", "dev", "41002", "b"), "apiVersion: v1\nkind: Config\nclusters:\ncontexts:\nusers:\n"},
	} {
		for vault, body := range map[string]string{"prod": c.prod, "dev": c.dev} {
			if err := e.filterKubeconfig(vault, "kubernetes", m, "kube/"+vault+".config", []byte(body)); err != nil {
				t.Fatalf("%s: %s's file: %v", name, vault, err)
			}
		}
		got, err := e.kubeMerger("prod", "kubernetes")("kube/config", map[string][]byte{"prod": []byte(c.prod), "dev": []byte(c.dev)})
		if err != nil || string(got) != c.want {
			t.Errorf("%s: %v\n%s\nwant\n%s", name, err, got, c.want)
		}
	}
}

// A vault's own file names only that vault's port and certificates and only
// its own names, each once. Such a file is refused when it is exported, and
// one that is on disk all the same is left out of the shared file while the
// other vaults' entries stay.
func TestKubeconfigOfOneVaultCannotNameAnother(t *testing.T) {
	e, m, cert := kubeFilterLab(t)
	prod := kubedFile(cert, "open", "prod", "41001", "aks")
	dev := kubedFile(cert, "open", "dev", "41002", "lab")
	_, prodContexts, _ := strings.Cut(prod, "contexts:\n")
	prodContexts, _, _ = strings.Cut(prodContexts, "users:\n")
	for name, bad := range map[string]string{
		"prod's port":             strings.Replace(dev, ":41002/", ":41001/", 1),
		"prod's certificate":      strings.Replace(dev, cert("dev", "cert.pem"), cert("prod", "cert.pem"), 1),
		"a context of prod's":     strings.Replace(dev, "contexts:\n- name: dev/lab", "contexts:\n- name: prod/aks", 1),
		"a cluster of prod's":     strings.Replace(dev, "clusters:\n- name: dev/lab", "clusters:\n- name: prod/aks", 1),
		"a user of prod's":        strings.Replace(dev, "users:\n- name: dev/lab", "users:\n- name: prod/aks", 1),
		"prod's user":             strings.Replace(dev, "user: dev/lab", "user: prod/aks", 1),
		"prod's cluster":          strings.Replace(dev, "cluster: dev/lab", "cluster: prod/aks", 1),
		"prod's whole context":    strings.Replace(dev, "users:\n", prodContexts+"users:\n", 1),
		"prod as current context": strings.Replace(dev, "current-context: dev/lab", "current-context: prod/aks", 1),
		"a name with no vault":    strings.ReplaceAll(dev, "dev/lab", "lab"),
		"a vault's name begun":    strings.ReplaceAll(dev, "dev/lab", "dev2/lab"),
		"a name twice":            kubedFile(cert, "open", "dev", "41002", "lab", "lab"),
		"a name that is a list":   strings.Replace(dev, "contexts:\n- name: dev/lab", "contexts:\n- name: [dev/lab]", 1),
	} {
		if bad == dev {
			t.Fatalf("%s: nothing replaced", name)
		}
		if err := e.filterKubeconfig("dev", "kubernetes", m, "kube/dev.config", []byte(bad)); err == nil {
			t.Errorf("%s: exported", name)
		}
		got, err := e.kubeMerger("prod", "kubernetes")("kube/config", map[string][]byte{"prod": []byte(prod), "dev": []byte(bad)})
		if err != nil || string(got) != joinKube(prod) {
			t.Errorf("%s: %v\n%s", name, err, got)
		}
	}
}

// What goes into the shared file is written from what was read: a name
// cannot carry lines of its own into it.
func TestSharedKubeconfigQuotesNames(t *testing.T) {
	e, _, cert := kubeFilterLab(t)
	for _, n := range []string{`x\ny: 1`, "x # y", "x: y", "é", `a\\b`, `a\"b`, "- x", "x'", `x\ncurrent-context: prod/aks`} {
		body := strings.ReplaceAll(kubedFile(cert, "open", "dev", "41002", "lab"), " dev/lab", ` "dev/`+n+`"`)
		root, err := e.checkKubeconfig("dev", "kubernetes", []byte(body))
		if err != nil {
			t.Fatalf("%q: %v", n, err)
		}
		again, err := e.checkKubeconfig("dev", "kubernetes", e.renderSharedKube("kubernetes", map[string][]byte{"dev": []byte(body)}))
		if err != nil {
			t.Fatalf("%q: %v", n, err)
		}
		if again["current-context"] != root["current-context"] || len(again["contexts"].([]any)) != 1 {
			t.Errorf("%q came back as %v", n, again)
		}
	}
}

// A vault with no port of its own (its channel is gone) exports nothing.
func TestKubeconfigNeedsTheVaultsOwnPort(t *testing.T) {
	e, m, cert := kubeFilterLab(t)
	if err := os.Remove(filepath.Join(e.root, "channels", "dev", "kubernetes", "api", "port")); err != nil {
		t.Fatal(err)
	}
	for _, port := range []string{"41001", "41002"} {
		if err := e.filterKubeconfig("dev", "kubernetes", m, "kube/dev.config", []byte(kubedFile(cert, "open", "dev", port, "lab"))); err == nil {
			t.Errorf("port %s passed", port)
		}
	}
}
