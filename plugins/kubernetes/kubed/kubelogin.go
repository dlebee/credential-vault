package main

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// The one exec credential kubed runs is kubelogin's get-token for AKS,
// signed in through the Azure CLI in the same vault. A kubeconfig may come
// from someone else, so nothing in its exec entry is run as written: kubed
// reads the few values below, checks each, and builds the arguments itself.

const (
	kubeloginCommand = "kubelogin"
	kubeloginLogin   = "azurecli"
	// aksServerID is the AKS server application, the audience of every
	// AKS sign-in. Microsoft documents it as the same in all Azure clouds.
	aksServerID = "6dae42f8-4368-4678-94ff-3960e28e3630"
)

var (
	guidRE     = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	flagNameRE = regexp.MustCompile(`^--?[a-z0-9][a-z0-9-]{0,39}$`)
)

// kubeloginFlags are the get-token options kubed understands, by the
// names and short names kubelogin gives them. Every one takes a value.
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
// that change nothing in what kubed runs: kubed builds its own arguments
// and passes none of these. Each takes a value, which is read and dropped.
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

// kubeloginRefused are options that would change the token itself. kubed
// cannot honour them, and dropping them would send the cluster another
// kind of token than the file asks for.
var kubeloginRefused = map[string]string{
	"--pop-enabled": "this kubeconfig asks kubelogin for a proof-of-possession token (--pop-enabled), which the vault cannot get: use a kubeconfig without it",
	"--pop-claims":  "this kubeconfig asks kubelogin for a proof-of-possession token (--pop-claims), which the vault cannot get: use a kubeconfig without it",
	"--legacy":      "this kubeconfig asks kubelogin for a legacy token (--legacy), which the vault cannot get: use a kubeconfig without it",
}

// kubeloginEnvironments are the Azure cloud names kubelogin knows, in the
// spelling kubed passes on.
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

// errNotAKSAtUse is what a stored cluster answers when it would sign in
// with Azure but its address is not an AKS one.
var errNotAKSAtUse = errors.New("this cluster asks for an Azure sign-in, but its address is not an AKS address: remove it")

// isAKSServer reports whether server is an AKS API server address: https,
// port 443 or none, and a host name under one of the AKS suffixes. The
// Azure sign-in is only ever sent to such an address, so a kubeconfig
// cannot have it sent to a server of its own.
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

// errExecAtUse is what a stored cluster answers when its exec entry is not
// one kubed runs (a cluster kept from a version that ran any command).
var errExecAtUse = errors.New("this cluster's sign-in command is not supported: remove it and add it again")

// checkExec refuses a kubeconfig whose exec entry kubed would not run:
// another command than kubelogin's, or a server that is not AKS.
func checkExec(k kubeFile) error {
	if k.Exec == nil {
		return nil
	}
	if _, err := kubeloginArgs(k.Exec); err != nil {
		return err
	}
	if !isAKSServer(k.Server) {
		return errors.New("this kubeconfig asks for an Azure sign-in, but its address is not an AKS address")
	}
	return nil
}

// kubeloginArgs returns the arguments kubed runs kubelogin with for ex, or
// why ex is refused. The result holds only fixed words and checked values:
// the AKS server id, GUIDs, and a known cloud name.
func kubeloginArgs(ex *execCred) ([]string, error) {
	base := ex.Command
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if base != kubeloginCommand || len(ex.Args) == 0 || ex.Args[0] != "get-token" {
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
func execAPIVersion(ex *execCred) string {
	if ex.APIVersion == "client.authentication.k8s.io/v1" {
		return ex.APIVersion
	}
	return "client.authentication.k8s.io/v1beta1"
}
