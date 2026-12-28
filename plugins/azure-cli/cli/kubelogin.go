package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// The sign-in for AKS clusters (cv/kubernetes/v1/kube-credential). The
// Kubernetes plugin runs no sign-in command itself: for a cluster whose
// kubeconfig has an exec entry it hands that entry and the cluster's
// address to the plugins in the vault, as data. This plugin answers for
// kubelogin's get-token, the one AKS uses. A kubeconfig may come from
// someone else, so nothing in its exec entry is run as written: the few
// values below are read, each is checked, and the arguments are built here.
const callKubeCredential = "cv/kubernetes/v1/kube-credential"

const (
	kubeloginCommand = "kubelogin"
	kubeloginLogin   = "azurecli"
	// aksServerID is the AKS server application, the audience of every
	// AKS sign-in. Microsoft documents it as the same in all Azure clouds.
	aksServerID = "6dae42f8-4368-4678-94ff-3960e28e3630"

	kubeloginMissing = "kubelogin is missing: add it from the Azure CLI tab"
	notAKSAddress    = "this cluster asks for an Azure sign-in, but its address is not an AKS address, so no token is given for it"
)

// kubeExec is a kubeconfig user's exec entry: what the Kubernetes plugin
// read from the file, and what this plugin gives back for kubectl in the
// vault's shell. It never holds the file's env.
type kubeExec struct {
	APIVersion string   `json:"apiVersion,omitempty"`
	Command    string   `json:"command"`
	Args       []string `json:"args"`
}

// kubeCredentialParams is one question from the Kubernetes plugin. With
// Check the answer says only whether the sign-in is this plugin's and
// acceptable; nothing is run.
type kubeCredentialParams struct {
	Server string   `json:"server"`
	Exec   kubeExec `json:"exec"`
	Check  bool     `json:"check,omitempty"`
}

// kubeCredentialAnswer is the answer. Mine false: not a sign-in of this
// plugin. Mine with Refused: this plugin's, and why no token is given.
// Otherwise Exec is the checked entry for kubectl in the vault's shell,
// and without Check there is a Token and when it ends. Problem is for a
// Check: the sign-in is acceptable, but a token cannot be had right now.
type kubeCredentialAnswer struct {
	Mine      bool      `json:"mine"`
	Refused   string    `json:"refused,omitempty"`
	Problem   string    `json:"problem,omitempty"`
	Token     string    `json:"token,omitempty"`
	ExpiresAt string    `json:"expiresAt,omitempty"`
	Exec      *kubeExec `json:"exec,omitempty"`
}

var (
	guidRE     = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	flagNameRE = regexp.MustCompile(`^--?[a-z0-9][a-z0-9-]{0,39}$`)
)

// kubeloginFlags are the get-token options this plugin understands, by
// the names and short names kubelogin gives them. Every one takes a value.
var kubeloginFlags = map[string]string{
	"--login": "login", "-l": "login",
	"--server-id":   "server-id",
	"--client-id":   "client-id",
	"--tenant-id":   "tenant-id",
	"-t":            "tenant-id",
	"--environment": "environment",
	"-e":            "environment",
}

// kubeloginDropped are get-token options a person's own file can hold
// that change nothing in what is run: the arguments are built here and
// none of these is passed. Each takes a value, which is read and dropped.
// The cache folders are for sign-ins kubelogin keeps itself, --subscription
// picks among az's accounts, and the last two are for a browser sign-in.
var kubeloginDropped = map[string]bool{
	"--cache-dir":       true,
	"--token-cache-dir": true,
	"--subscription":    true,
	"-s":                true,
	"--redirect-url":    true,
	"--login-hint":      true,
}

// kubeloginRefused are options that would change the token itself. They
// cannot be honoured, and dropping them would send the cluster another
// kind of token than the file asks for.
var kubeloginRefused = map[string]string{
	"--pop-enabled": "this kubeconfig asks kubelogin for a proof-of-possession token (--pop-enabled), which the vault cannot get: use a kubeconfig without it",
	"--pop-claims":  "this kubeconfig asks kubelogin for a proof-of-possession token (--pop-claims), which the vault cannot get: use a kubeconfig without it",
	"--legacy":      "this kubeconfig asks kubelogin for a legacy token (--legacy), which the vault cannot get: use a kubeconfig without it",
}

// kubeloginEnvironments are the Azure cloud names kubelogin knows, in the
// spelling passed on.
var kubeloginEnvironments = map[string]string{
	"azurecloud":             "AzureCloud",
	"azurepublic":            "AzurePublic",
	"azurepubliccloud":       "AzurePublicCloud",
	"azureusgovernment":      "AzureUSGovernment",
	"azureusgovernmentcloud": "AzureUSGovernmentCloud",
	"azurechinacloud":        "AzureChinaCloud",
}

// aksHostSuffixes are the names AKS gives API servers, as Microsoft
// documents them: Azure public (private clusters included), Azure US
// Government, and Azure operated by 21Vianet.
var aksHostSuffixes = []string{
	".azmk8s.io",
	".cx.aks.containerservice.azure.us",
	".cx.prod.service.azk8s.cn",
}

var hostNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// isAKSServer reports whether server is an AKS API server address: https,
// port 443 or none, and a host name under one of the AKS suffixes. A token
// is only ever given for such an address, so a kubeconfig cannot have the
// Azure sign-in sent to a server of its own.
func isAKSServer(server string) bool {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return false
	}
	if p := u.Port(); p != "" && p != "443" {
		return false
	}
	if strings.HasSuffix(u.Host, ":") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if len(host) > 253 || !hostNameRE.MatchString(host) {
		return false
	}
	for _, suffix := range aksHostSuffixes {
		// The suffix starts with a dot, so it ends on a label boundary,
		// and something must come before it.
		if len(host) > len(suffix) && strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// isKubelogin reports whether an exec entry's command is kubelogin, by
// its base name. Any other command is not this plugin's to answer for.
func isKubelogin(command string) bool {
	if i := strings.LastIndex(command, "/"); i >= 0 {
		command = command[i+1:]
	}
	return command == kubeloginCommand
}

// kubeloginArgs returns the arguments kubelogin is run with for ex, or
// why ex is refused. The result holds only fixed words and checked values:
// the AKS server id, GUIDs, and a known cloud name.
func kubeloginArgs(ex kubeExec) ([]string, error) {
	if !isKubelogin(ex.Command) || len(ex.Args) == 0 || ex.Args[0] != "get-token" {
		return nil, errors.New("the sign-in command in this kubeconfig is not supported: only kubelogin get-token (for AKS) can be used")
	}
	vals := map[string]string{}
	rest := ex.Args[1:]
	for i := 0; i < len(rest); i++ {
		name, val, inline := strings.Cut(rest[i], "=")
		if why, refused := kubeloginRefused[name]; refused {
			return nil, errors.New(why)
		}
		if kubeloginDropped[name] {
			if !inline {
				if i+1 >= len(rest) {
					return nil, fmt.Errorf("kubelogin option %s has no value", name)
				}
				i++
			}
			continue
		}
		key, ok := kubeloginFlags[name]
		if !ok {
			if !flagNameRE.MatchString(name) {
				return nil, errors.New("the kubelogin arguments in this kubeconfig are not supported")
			}
			return nil, fmt.Errorf("kubelogin option %s is not supported", name)
		}
		if !inline {
			if i+1 >= len(rest) {
				return nil, fmt.Errorf("kubelogin option %s has no value", name)
			}
			i++
			val = rest[i]
		}
		if _, twice := vals[key]; twice {
			return nil, fmt.Errorf("kubelogin option --%s is given twice", key)
		}
		vals[key] = val
	}
	// devicecode is what az aks get-credentials writes, and interactive
	// is what a person's own file may say. Nobody could answer a device
	// code or a browser from inside the vault, and the vault has az's
	// sign-in, so all three are run as azurecli.
	switch vals["login"] {
	case kubeloginLogin, "devicecode", "interactive":
	case "":
		return nil, errors.New("kubelogin needs --login azurecli")
	default:
		return nil, errors.New("this kubelogin sign-in method is not supported: use --login azurecli")
	}
	if !strings.EqualFold(vals["server-id"], aksServerID) {
		return nil, errors.New("kubelogin --server-id is not the AKS one")
	}
	args := []string{"get-token", "--login", kubeloginLogin, "--server-id", aksServerID}
	for _, key := range []string{"client-id", "tenant-id"} {
		v, ok := vals[key]
		if !ok {
			continue
		}
		if !guidRE.MatchString(v) {
			return nil, fmt.Errorf("kubelogin --%s is not an id", key)
		}
		args = append(args, "--"+key, strings.ToLower(v))
	}
	if v, ok := vals["environment"]; ok {
		env, known := kubeloginEnvironments[strings.ToLower(v)]
		if !known {
			return nil, errors.New("kubelogin --environment is not a known Azure cloud")
		}
		args = append(args, "--environment", env)
	}
	return args, nil
}

// execAPIVersion is the exec credential version written for kubectl in the
// vault: the file's when it is one kubectl knows.
func execAPIVersion(ex kubeExec) string {
	if ex.APIVersion == "client.authentication.k8s.io/v1" {
		return ex.APIVersion
	}
	return "client.authentication.k8s.io/v1beta1"
}

// kubeCredential answers the Kubernetes plugin for one cluster's sign-in.
// Only kubelogin is this plugin's. A token is given only when the entry
// passes every check and the cluster's address is an AKS one.
func (d *daemon) kubeCredential(ctx context.Context, p kubeCredentialParams) kubeCredentialAnswer {
	if !isKubelogin(p.Exec.Command) {
		return kubeCredentialAnswer{}
	}
	args, err := kubeloginArgs(p.Exec)
	if err != nil {
		return kubeCredentialAnswer{Mine: true, Refused: err.Error()}
	}
	if !isAKSServer(p.Server) {
		return kubeCredentialAnswer{Mine: true, Refused: notAKSAddress}
	}
	out := kubeCredentialAnswer{Mine: true, Exec: &kubeExec{
		APIVersion: execAPIVersion(p.Exec),
		Command:    kubeloginCommand,
		Args:       args,
	}}
	bin, found := d.az.kubeloginPath()
	if p.Check {
		if !found {
			out.Problem = kubeloginMissing
		}
		return out
	}
	if !found {
		return kubeCredentialAnswer{Mine: true, Refused: kubeloginMissing}
	}
	token, exp, err := d.az.kubeloginToken(ctx, bin, args)
	if err != nil {
		return kubeCredentialAnswer{Mine: true, Refused: err.Error()}
	}
	out.Token = token
	if !exp.IsZero() {
		out.ExpiresAt = exp.UTC().Format(time.RFC3339)
	}
	return out
}

// kubeloginPath is where kubelogin is, and whether it is there at all. It
// is an optional tool the app can add while the daemon runs, so a path
// that was not configured is looked up each time.
func (c *azClient) kubeloginPath() (string, bool) {
	bin := c.kubeBin
	if !c.kubeFixed {
		bin = lookTool(kubeloginCommand, c.toolsDir)
	}
	if bin == "" {
		return "", false
	}
	if _, err := os.Stat(bin); err != nil && !strings.Contains(bin, string(os.PathSeparator)) {
		if _, lookErr := exec.LookPath(bin); lookErr != nil {
			return "", false
		}
	}
	return bin, true
}

// kubeloginToken runs kubelogin with args, which are this plugin's own,
// in az's environment, and reads the token from the ExecCredential it
// prints. kubelogin's output is never repeated in the error: only Entra's
// own error number is.
func (c *azClient) kubeloginToken(ctx context.Context, bin string, args []string) (string, time.Time, error) {
	res, err := c.runner.Run(ctx, bin, args, c.env, nil)
	if err != nil {
		why := ""
		if code := entraError.Find(append(append([]byte(nil), res.Stdout...), res.Stderr...)); code != nil {
			why = " (" + string(code) + ")"
		}
		return "", time.Time{}, fmt.Errorf("kubelogin could not get a token for this cluster%s: sign in again from the Azure CLI tab", why)
	}
	token, expires, ok := execCredential(res.Stdout)
	if !ok {
		return "", time.Time{}, errors.New("kubelogin gave no token for this cluster: sign in again from the Azure CLI tab")
	}
	var exp time.Time
	if expires != "" {
		if t, err := time.Parse(time.RFC3339, expires); err == nil {
			exp = t
		} else if t, err := time.Parse(time.RFC3339Nano, expires); err == nil {
			exp = t
		}
	}
	return token, exp, nil
}

// execCredential finds the ExecCredential in what kubelogin wrote. The
// runner keeps the tool's two outputs together, so a warning line may come
// before or after it: the whole output is tried first, then each line.
func execCredential(out []byte) (token, expires string, ok bool) {
	read := func(b []byte) bool {
		var doc struct {
			Status struct {
				Token               string `json:"token"`
				ExpirationTimestamp string `json:"expirationTimestamp"`
			} `json:"status"`
		}
		if json.Unmarshal(b, &doc) != nil || doc.Status.Token == "" {
			return false
		}
		token, expires = doc.Status.Token, doc.Status.ExpirationTimestamp
		return true
	}
	if read(out) {
		return token, expires, true
	}
	for _, line := range bytes.Split(out, []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) > 0 && line[0] == '{' && read(line) {
			return token, expires, true
		}
	}
	return "", "", false
}
