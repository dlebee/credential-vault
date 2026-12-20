// Command standin answers like kubectl, az, doctl, and linode-cli for tests.
// The test builds it under those names. It never talks to the real tools.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	name := filepath.Base(os.Args[0])
	args := os.Args[1:]
	switch name {
	case "kubectl":
		fmt.Println(`{"clientVersion":{"gitVersion":"v1.39.2"}}`)
	case "az":
		az(args)
	case "doctl":
		doctl(args)
	case "linode-cli":
		linode(args)
	default:
		fmt.Fprintf(os.Stderr, "standin: unknown name %s\n", name)
		os.Exit(2)
	}
}

func az(args []string) {
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "account list"):
		fmt.Println(`[{"id":"sub-a","name":"Subscription A"},{"id":"sub-b","name":"Subscription B"}]`)
	case strings.Contains(joined, "aks list") && strings.Contains(joined, "sub-a"):
		fmt.Println(`[{"name":"aks-prod","location":"eastus","resourceGroup":"rg-prod","kubernetesVersion":"1.29.7","id":"/subscriptions/sub-a/resourceGroups/rg-prod/providers/Microsoft.ContainerService/managedClusters/aks-prod"}]`)
	case strings.Contains(joined, "aks list") && strings.Contains(joined, "sub-b"):
		fmt.Println(`[{"name":"aks-staging","location":"eastus","resourceGroup":"rg-staging","kubernetesVersion":"1.39.0","id":"/subscriptions/sub-b/resourceGroups/rg-staging/providers/Microsoft.ContainerService/managedClusters/aks-staging"}]`)
	case strings.Contains(joined, "get-credentials"):
		path := flagValue(args, "--file")
		if path == "" {
			fmt.Fprintln(os.Stderr, "missing --file")
			os.Exit(2)
		}
		if err := os.WriteFile(path, kubeconfigBytes(), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "az: unexpected %s\n", joined)
		os.Exit(2)
	}
}

func doctl(args []string) {
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "cluster list"):
		fmt.Println(`[{"id":"doks-lab","name":"doks-lab","region":"nyc1","version":"1.30.2"}]`)
	case strings.Contains(joined, "kubeconfig save"):
		path := os.Getenv("KUBECONFIG")
		if path == "" {
			fmt.Fprintln(os.Stderr, "KUBECONFIG empty")
			os.Exit(2)
		}
		if err := os.WriteFile(path, kubeconfigBytes(), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "doctl: unexpected %s\n", joined)
		os.Exit(2)
	}
}

func linode(args []string) {
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "clusters-list"):
		fmt.Println(`[{"id":101,"label":"lke-dev","region":"us-east","k8s_version":"1.29.4"}]`)
	case strings.Contains(joined, "kubeconfig-view"):
		fmt.Printf(`[{"kubeconfig":%q}]`+"\n", string(kubeconfigBytes()))
	default:
		fmt.Fprintf(os.Stderr, "linode-cli: unexpected %s\n", joined)
		os.Exit(2)
	}
}

func kubeconfigBytes() []byte {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "kubeconfig.yaml"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return b
}

func flagValue(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}
