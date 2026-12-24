package main

import "strings"

// audience is one kind of Azure token the vault hands out for az on the
// Mac, and the only hosts it may be sent to. The table is fixed. Every host
// in it is a Microsoft service that reads the token itself; hosts where a
// customer's own code sees the request (web apps and their scm sites,
// container apps, functions) are left out on purpose, because anyone can
// own one and would receive the token.
type audience struct {
	// resource is what the vault's az is asked for.
	resource string
	// names are the ways az and its extensions write this audience.
	names []string
	// hosts are exact names; one that starts with a dot stands for exactly
	// one more label, so names nested deeper are not covered.
	hosts []string
}

var audiences = []audience{
	{
		resource: "https://management.core.windows.net/",
		names:    []string{"https://management.core.windows.net", "https://management.azure.com"},
		hosts:    []string{"management.azure.com", ".management.azure.com"},
	},
	{
		resource: "https://graph.microsoft.com/",
		names:    []string{"https://graph.microsoft.com"},
		hosts:    []string{"graph.microsoft.com"},
	},
	{
		resource: "https://vault.azure.net",
		names:    []string{"https://vault.azure.net"},
		hosts:    []string{".vault.azure.net"},
	},
	{
		resource: "https://managedhsm.azure.net",
		names:    []string{"https://managedhsm.azure.net"},
		hosts:    []string{".managedhsm.azure.net"},
	},
	{
		resource: "https://storage.azure.com/",
		names:    []string{"https://storage.azure.com"},
		hosts: []string{
			".blob.core.windows.net", ".queue.core.windows.net", ".table.core.windows.net",
			".file.core.windows.net", ".dfs.core.windows.net",
		},
	},
	{
		resource: "https://api.loganalytics.io",
		names:    []string{"https://api.loganalytics.io", "https://api.loganalytics.azure.com"},
		hosts:    []string{"api.loganalytics.io", "api.loganalytics.azure.com"},
	},
	{
		resource: "https://api.applicationinsights.io",
		names:    []string{"https://api.applicationinsights.io"},
		hosts:    []string{"api.applicationinsights.io"},
	},
	{
		resource: "https://containerregistry.azure.net",
		names:    []string{"https://containerregistry.azure.net"},
		hosts:    []string{".azurecr.io"},
	},
	{
		resource: azureDevOpsResource,
		names:    []string{azureDevOpsResource, "https://app.vssps.visualstudio.com"},
		hosts: []string{
			"dev.azure.com", ".dev.azure.com",
			".visualstudio.com", ".vssps.visualstudio.com", ".vsrm.visualstudio.com",
			".pkgs.visualstudio.com", ".feeds.visualstudio.com", ".extmgmt.visualstudio.com",
			".vsaex.visualstudio.com", ".vstmr.visualstudio.com", ".almsearch.visualstudio.com",
		},
	},
}

// audienceFor finds the table's row for the audience az asked for.
func audienceFor(name string) (audience, bool) {
	name = strings.TrimRight(strings.ToLower(strings.TrimSpace(name)), "/")
	for _, a := range audiences {
		for _, n := range a.names {
			if n == name {
				return a, true
			}
		}
	}
	return audience{}, false
}

// serves reports whether host may receive this audience's token.
func (a audience) serves(host string) bool {
	for _, h := range a.hosts {
		if h[0] != '.' {
			if host == h {
				return true
			}
			continue
		}
		if label, ok := strings.CutSuffix(host, h); ok && label != "" && !strings.Contains(label, ".") {
			return true
		}
	}
	return false
}
