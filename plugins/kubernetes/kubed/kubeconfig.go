package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"gopkg.in/yaml.v3"
)

// kubeFile is the subset of a kubeconfig kubed needs: one cluster and the
// one user that goes with it.
type kubeFile struct {
	Server   string
	CAData   []byte
	Token    string
	CertData []byte
	KeyData  []byte
	Exec     *execCred
	Insecure bool
}

// execCred is a user's exec entry as the file wrote it. kubed never runs
// it: it goes, as data, to the plugin in the vault that signs in for the
// cluster (see signIns). The file's env is not read at all.
type execCred struct {
	APIVersion string
	Command    string
	Args       []string
}

// kubeDoc is the part of a kubeconfig file kubed reads. Scalars are read
// as text, so a quoted "true" or a token made of digits is taken as is.
type kubeDoc struct {
	CurrentContext string `yaml:"current-context"`
	Clusters       []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server   string `yaml:"server"`
			CAData   string `yaml:"certificate-authority-data"`
			Insecure string `yaml:"insecure-skip-tls-verify"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Users []struct {
		Name string `yaml:"name"`
		User struct {
			Token    string `yaml:"token"`
			CertData string `yaml:"client-certificate-data"`
			KeyData  string `yaml:"client-key-data"`
			Exec     *struct {
				APIVersion string   `yaml:"apiVersion"`
				Command    string   `yaml:"command"`
				Args       []string `yaml:"args"`
			} `yaml:"exec"`
		} `yaml:"user"`
	} `yaml:"users"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
}

func readKubeDoc(raw []byte) (kubeDoc, error) {
	if strings.TrimSpace(string(raw)) == "" {
		return kubeDoc{}, fmt.Errorf("kubeconfig is empty")
	}
	var doc kubeDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		// A type error quotes the value it could not read, which may be
		// part of a credential: say only that the file is not a kubeconfig.
		var te *yaml.TypeError
		if errors.As(err, &te) {
			return kubeDoc{}, fmt.Errorf("the file is not a kubeconfig")
		}
		return kubeDoc{}, fmt.Errorf("kubeconfig: %w", err)
	}
	return doc, nil
}

// cluster returns the one cluster with this name.
func (d kubeDoc) cluster(name string) (kubeFile, error) {
	var out kubeFile
	found := 0
	for _, c := range d.Clusters {
		if c.Name != name {
			continue
		}
		found++
		ca, err := decodeB64(c.Cluster.CAData)
		if err != nil {
			return kubeFile{}, fmt.Errorf("certificate-authority-data: %w", err)
		}
		out = kubeFile{Server: strings.TrimSpace(c.Cluster.Server), CAData: ca, Insecure: c.Cluster.Insecure == "true"}
	}
	switch {
	case found == 0:
		return kubeFile{}, fmt.Errorf("cluster %q is not in the file", name)
	case found > 1:
		return kubeFile{}, sameNameError(fmt.Sprintf("the file has %d clusters named %q", found, name))
	}
	return checkServer(out)
}

func checkServer(k kubeFile) (kubeFile, error) {
	if k.Server == "" {
		return kubeFile{}, fmt.Errorf("kubeconfig has no cluster server")
	}
	if _, err := url.Parse(k.Server); err != nil {
		return kubeFile{}, fmt.Errorf("cluster server: %w", err)
	}
	return k, nil
}

// addUser puts the credentials of the one user with this name into k.
func (d kubeDoc) addUser(k kubeFile, name string) (kubeFile, error) {
	found := 0
	for _, u := range d.Users {
		if u.Name != name {
			continue
		}
		found++
		cert, err := decodeB64(u.User.CertData)
		if err != nil {
			return kubeFile{}, fmt.Errorf("client-certificate-data: %w", err)
		}
		key, err := decodeB64(u.User.KeyData)
		if err != nil {
			return kubeFile{}, fmt.Errorf("client-key-data: %w", err)
		}
		k.Token, k.CertData, k.KeyData, k.Exec = u.User.Token, cert, key, nil
		if e := u.User.Exec; e != nil {
			k.Exec = &execCred{APIVersion: e.APIVersion, Command: e.Command, Args: e.Args}
		}
	}
	switch {
	case found == 0:
		return kubeFile{}, fmt.Errorf("user %q is not in the file", name)
	case found > 1:
		return kubeFile{}, sameNameError(fmt.Sprintf("the file has %d users named %q", found, name))
	}
	return k, nil
}

// context resolves one context to its own cluster and its own user, by
// name. Nothing is taken from any other cluster or user in the file.
func (d kubeDoc) context(i int) (kubeFile, error) {
	k, err := d.resolve(i)
	if err != nil {
		return kubeFile{}, fmt.Errorf("context %s: %w", d.Contexts[i].Name, err)
	}
	return k, nil
}

// resolve is context, with an error that does not name the context.
func (d kubeDoc) resolve(i int) (kubeFile, error) {
	c := d.Contexts[i]
	k, err := d.cluster(c.Context.Cluster)
	if err != nil {
		return kubeFile{}, err
	}
	if c.Context.User == "" {
		return kubeFile{}, errors.New("it names no user")
	}
	return d.addUser(k, c.Context.User)
}

// only is for a file with no contexts: its single cluster, with its single
// user if it has one. With more than one of either there is no telling
// which user goes with which cluster, so the file is refused.
func (d kubeDoc) only() (kubeFile, error) {
	if len(d.Clusters) == 0 {
		return kubeFile{}, fmt.Errorf("kubeconfig has no cluster server")
	}
	if len(d.Clusters) > 1 || len(d.Users) > 1 {
		return kubeFile{}, fmt.Errorf("kubeconfig has several clusters or users and no contexts: add a context for each cluster")
	}
	k, err := d.cluster(d.Clusters[0].Name)
	if err != nil || len(d.Users) == 0 {
		return k, err
	}
	return d.addUser(k, d.Users[0].Name)
}

// parseKubeconfig reads a kubeconfig that stands for one cluster: its
// current context, else its first.
func parseKubeconfig(raw []byte) (kubeFile, error) {
	doc, err := readKubeDoc(raw)
	if err != nil {
		return kubeFile{}, err
	}
	if len(doc.Contexts) == 0 {
		return doc.only()
	}
	pick := 0
	for i, c := range doc.Contexts {
		if c.Name == doc.CurrentContext {
			pick = i
			break
		}
	}
	return doc.context(pick)
}

// errImportAgain is what a cluster stored from a file with several
// contexts answers when it cannot be told which context it was.
var errImportAgain = errors.New("this cluster came from a file with several contexts and cannot be trusted to be the right one: remove it and import the file again")

// parseStoredKubeconfig reads the kubeconfig stored for cluster name.
// kubed stores one context per cluster. A file kept whole by an earlier
// version may hold several: then only the context that has the cluster's
// name is used, never another one's server or credentials.
func parseStoredKubeconfig(raw []byte, name string) (kubeFile, error) {
	doc, err := readKubeDoc(raw)
	if err != nil {
		return kubeFile{}, err
	}
	if len(doc.Contexts) <= 1 {
		return parseKubeconfig(raw)
	}
	pick := -1
	for i, c := range doc.Contexts {
		if sanitizeClusterName(c.Name) != name {
			continue
		}
		if pick >= 0 {
			return kubeFile{}, errImportAgain
		}
		pick = i
	}
	if pick < 0 {
		return kubeFile{}, errImportAgain
	}
	return doc.context(pick)
}

// checkCA refuses a kubeconfig whose certificate-authority-data holds no
// certificate kubed can read. Such a cluster could only be reached by
// trusting something other than what the file names.
func checkCA(k kubeFile) error {
	if _, err := clusterRoots(k); err != nil {
		return errors.New("the certificate authority in this kubeconfig cannot be read")
	}
	return nil
}

type namedKube struct {
	Name string
	File kubeFile
	// At is the context's place in the file.
	At int
}

// refusedContext is a context of an imported file that kubed cannot use,
// with the reason.
type refusedContext struct {
	What string // "context", or "cluster" when its name is the trouble
	Name string
	Err  error
	// At is the context's place in the file: the list is shown in the
	// file's order.
	At int
}

// sameNameError is a file with two clusters or two users of one name:
// there is no telling which one a context means, so the file is refused
// whole.
type sameNameError string

func (e sameNameError) Error() string { return string(e) }

// parseKubeconfigContexts splits a kubeconfig into one entry per context,
// each with its own cluster and user. A context kubed cannot use (its
// cluster or user is missing, its certificate authority cannot be read)
// is returned in refused with the reason, and the others are still
// returned. A file that is not a kubeconfig, or that names two clusters
// or two users alike, is refused whole. A context's sign-in command is
// not looked at here: the caller asks the plugins in the vault about it.
func parseKubeconfigContexts(raw []byte) (parts []namedKube, refused []refusedContext, err error) {
	doc, err := readKubeDoc(raw)
	if err != nil {
		return nil, nil, err
	}
	if len(doc.Contexts) == 0 {
		one, err := doc.only()
		if err != nil {
			return nil, nil, err
		}
		if err := checkCA(one); err != nil {
			return nil, nil, err
		}
		return []namedKube{{Name: "imported", File: one}}, nil, nil
	}
	for i, c := range doc.Contexts {
		k, err := doc.resolve(i)
		var same sameNameError
		if errors.As(err, &same) {
			return nil, nil, fmt.Errorf("context %s: %w", c.Name, err)
		}
		if err == nil {
			err = checkCA(k)
		}
		if err != nil {
			refused = append(refused, refusedContext{What: "context", Name: c.Name, Err: err, At: i})
			continue
		}
		parts = append(parts, namedKube{Name: sanitizeClusterName(c.Name), File: k, At: i})
	}
	return parts, refused, nil
}

// renderKubeconfig writes k as the kubeconfig kubed stores, with one
// context called name. Only what kubed read and checked is written:
// nothing else from the file the cluster came from is kept. Of an exec
// entry that is the command's name, without the folder the file gave, so
// that nothing here can be run by a path the file chose, and its
// arguments as written. The arguments are kept because they are what the
// plugin that signs in is asked about, each time a token is needed: that
// plugin checks them and builds its own. kubed does not run the entry, and
// this file is not given to kubectl.
func renderKubeconfig(name string, k kubeFile) ([]byte, error) {
	user := userEntry(k)
	if k.Exec != nil {
		ex := map[string]any{"command": baseName(k.Exec.Command), "args": k.Exec.Args}
		if k.Exec.APIVersion != "" {
			ex["apiVersion"] = k.Exec.APIVersion
		}
		user["exec"] = ex
	}
	return yaml.Marshal(map[string]any{
		"apiVersion":      "v1",
		"kind":            "Config",
		"clusters":        []map[string]any{{"name": name, "cluster": clusterEntry(k)}},
		"users":           []map[string]any{{"name": name, "user": user}},
		"contexts":        []map[string]any{{"name": name, "context": map[string]any{"cluster": name, "user": name}}},
		"current-context": name,
	})
}

// clusterEntry is a kubeconfig cluster made from the fields kubed read.
func clusterEntry(k kubeFile) map[string]any {
	c := map[string]any{"server": k.Server}
	if len(k.CAData) > 0 {
		c["certificate-authority-data"] = base64.StdEncoding.EncodeToString(k.CAData)
	}
	if k.Insecure {
		c["insecure-skip-tls-verify"] = true
	}
	return c
}

// userEntry is a kubeconfig user made from the fields kubed read, without
// any sign-in command.
func userEntry(k kubeFile) map[string]any {
	u := map[string]any{}
	if k.Token != "" {
		u["token"] = k.Token
	}
	if len(k.CertData) > 0 {
		u["client-certificate-data"] = base64.StdEncoding.EncodeToString(k.CertData)
	}
	if len(k.KeyData) > 0 {
		u["client-key-data"] = base64.StdEncoding.EncodeToString(k.KeyData)
	}
	return u
}

// shellUserEntry is the user written for kubectl in the vault's shell.
// For a cluster that signs in with a command, the exec entry is the one
// the plugin that claimed the sign-in gave, written as given, or none
// while no plugin has claimed it. The entry of the file the cluster came
// from is never written there.
func shellUserEntry(k kubeFile, m clusterMeta) map[string]any {
	u := userEntry(k)
	if k.Exec != nil && m.SignIn != "" && m.SignInExec != nil {
		u["exec"] = map[string]any{
			"apiVersion":         m.SignInExec.APIVersion,
			"command":            m.SignInExec.Command,
			"args":               m.SignInExec.Args,
			"interactiveMode":    "Never",
			"provideClusterInfo": false,
		}
	}
	return u
}

func serverHost(server string) (host string, err error) {
	u, err := url.Parse(server)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", fmt.Errorf("server %q has no host", server)
	}
	return u.Host, nil
}

func askHostFromServer(server string) (string, error) {
	u, err := url.Parse(server)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("server %q has no host", server)
	}
	port := u.Port()
	if port == "" || port == "443" {
		return host, nil
	}
	return host + ":" + port, nil
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(s)
	}
	return b, err
}

func sanitizeClusterName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "/", "-")
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "cluster"
	}
	if len(out) > 63 {
		out = out[:63]
	}
	return out
}

func yamlQuote(s string) string {
	if s == "" {
		return `""`
	}
	if strings.ContainsAny(s, ":#{}[]&*?|>!%@`'\"\n") || strings.Contains(s, " ") {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return s
}
