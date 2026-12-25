//go:build fakes

package internet

// Token defaults. Config replaces whichever of these a test sets.
const (
	// DefaultGitHubToken is the GitHub credential accepted when Config.GitHubToken is empty.
	DefaultGitHubToken = "gho_lab"
	// DefaultEntraToken is the Entra access token issued when Config.EntraToken is empty.
	// ARM accepts it too, unless Config.ARMToken is set.
	DefaultEntraToken = "entra-lab"
	// DefaultEntraRefreshToken is the refresh token the Entra token endpoint accepts.
	DefaultEntraRefreshToken = "entra-lab-refresh"
	// DefaultAKSToken is the bearer token on the AKS kubeconfigs and the AKS API.
	DefaultAKSToken = "aks-lab"
	// DefaultDigitalOceanToken is the DigitalOcean API token when Config.DigitalOceanToken is empty.
	DefaultDigitalOceanToken = "do-lab"
	// DefaultLinodeToken is the Linode API token when Config.LinodeToken is empty.
	DefaultLinodeToken = "linode-lab"
	// DefaultDOKubeToken is the cluster credential inside the DOKS kubeconfig.
	// It is not a DigitalOcean API token, and no DOKS API server is hosted here.
	DefaultDOKubeToken = "doks-lab-token"
	// DefaultLinodeKubeToken is the cluster credential inside the LKE kubeconfig.
	// No LKE API server is hosted here.
	DefaultLinodeKubeToken = "lke-lab-token"
)

// GitHub's lab account and device-code prompt, matching the component samples.
const (
	// GitHubLogin is the login returned by GET /user.
	GitHubLogin = "lab-user"
	// GitHubUserCode is the user_code a device-code response shows.
	GitHubUserCode = "LAB1-CODE"
	// GitHubDeviceCode is the device_code a client polls with.
	GitHubDeviceCode = "lab-github-device"
	// GitHubVerificationURL is the page where a person enters GitHubUserCode.
	GitHubVerificationURL = "https://github.com/login/device"
)

// Entra's lab account. The tenant segment of a request URL is not checked;
// these are the claims a successful token response carries.
const (
	// EntraAccount is the preferred_username in the id_token.
	EntraAccount = "lab@example.com"
	// EntraTenantName is the display name returned by ARM's tenant list.
	EntraTenantName = "Lab Tenant"
	// EntraTenantID is the tenant id in tokens and subscription records.
	EntraTenantID = "11111111-1111-1111-1111-111111111111"
	// EntraObjectID is the user object id in the id_token.
	EntraObjectID = "00000000-0000-0000-0000-000000000001"
	// EntraUserCode is the user_code a device-code response shows.
	EntraUserCode = "LABCODE1"
	// EntraDeviceCode is the device_code a client polls with.
	EntraDeviceCode = "lab-entra-device"
	// EntraVerificationURL is the page where a person enters EntraUserCode.
	EntraVerificationURL = "https://microsoft.com/devicelogin"
)

// Two Azure subscriptions. aks-prod is in the first, aks-staging in the second,
// so a client that lists managed clusters per subscription sees both.
const (
	// SubA is the first subscription id.
	SubA = "sub-a"
	// SubAName is the display name of SubA.
	SubAName = "Subscription A"
	// SubB is the second subscription id.
	SubB = "sub-b"
	// SubBName is the display name of SubB.
	SubBName = "Subscription B"
)

// AKS clusters. Both kubeconfigs point at AKSHost; only one API server is hosted.
const (
	// AKSHost is the Kubernetes API name served here.
	AKSHost = "aks-prod-dns-1a2b.hcp.eastus.azmk8s.io"
	// AKSProd is the cluster in SubA.
	AKSProd = "aks-prod"
	// AKSProdRG is AKSProd's resource group.
	AKSProdRG = "rg-prod"
	// AKSProdVersion is AKSProd's Kubernetes version.
	AKSProdVersion = "1.29.7"
	// AKSProdLocation is AKSProd's region.
	AKSProdLocation = "eastus"
	// AKSStaging is the cluster in SubB.
	AKSStaging = "aks-staging"
	// AKSStagingRG is AKSStaging's resource group.
	AKSStagingRG = "rg-staging"
	// AKSStagingVersion is AKSStaging's Kubernetes version.
	AKSStagingVersion = "1.39.0"
	// AKSStagingLocation is AKSStaging's region.
	AKSStagingLocation = "eastus"
	// AKSNamespace is the namespace that has a pod.
	AKSNamespace = "default"
	// AKSPodName is the pod in AKSNamespace.
	AKSPodName = "lab"
)

// DigitalOcean and Linode lab accounts and the one cluster each lists.
const (
	// DOAccountEmail is the email on GET /v2/account.
	DOAccountEmail = "lab@example.com"
	// DOClusterID is the DOKS cluster id, a UUID like the real API.
	DOClusterID = "5a9b9c6e-7d1f-4f6e-9a3b-0d0c0ffee001"
	// DOClusterName is the DOKS cluster name.
	DOClusterName = "doks-lab"
	// DORegion is the DOKS region slug.
	DORegion = "nyc1"
	// DOVersion is the DOKS Kubernetes version.
	DOVersion = "1.30.2"
	// DOKubeHost is the server name inside the DOKS kubeconfig.
	// DialContext refuses it: no DOKS API server is hosted.
	DOKubeHost = "doks-lab.k8s.ondigitalocean.com"

	// LinodeAccountEmail is the email on GET /v4/account.
	LinodeAccountEmail = "lab@example.com"
	// LinodeClusterID is the LKE cluster id, decimal.
	LinodeClusterID = "101"
	// LinodeClusterName is the LKE label.
	LinodeClusterName = "lke-dev"
	// LinodeRegion is the LKE region.
	LinodeRegion = "us-east"
	// LinodeVersion is the LKE Kubernetes version.
	LinodeVersion = "1.29.4"
	// LinodeKubeHost is the server name inside the LKE kubeconfig.
	// DialContext refuses it: no LKE API server is hosted.
	LinodeKubeHost = "101.us-east.linodelke.net"
)

// The Cloudflare lab.
const (
	// DefaultCloudflareToken is the access token a sign-in gets and
	// api.cloudflare.com takes. CloudflareRefreshToken renews it.
	DefaultCloudflareToken = "cloudflare-lab-access-token"
	CloudflareRefreshToken = "cloudflare-lab-refresh-token"
	// CloudflareUserCode is the code the person approves at
	// CloudflareVerificationURL; a client polls with CloudflareDeviceCode.
	CloudflareUserCode        = "eLabCode"
	CloudflareDeviceCode      = "lab-cloudflare-device"
	CloudflareVerificationURL = "https://dash.cloudflare.com/oauth2/device/verify"
	// CloudflareEmail is the user's.
	CloudflareEmail = "lab@example.com"
	// CloudflareAccountID and CloudflareAccountName are the one account.
	CloudflareAccountID   = "0123456789abcdef0123456789abcdef"
	CloudflareAccountName = "Lab"
	// CloudflareUploadToken is the short-lived token an upload of files gets.
	CloudflareUploadToken = "cloudflare-lab-upload-token"
)

// Service names for the switches. ServiceAll applies to every service.
const (
	// ServiceAll applies a switch to every service.
	ServiceAll = "all"
	// ServiceGitHub is github.com and api.github.com.
	ServiceGitHub = "github"
	// ServiceEntra is login.microsoftonline.com.
	ServiceEntra = "entra"
	// ServiceARM is management.azure.com.
	ServiceARM = "arm"
	// ServiceAKS is the Kubernetes API at AKSHost.
	ServiceAKS = "aks"
	// ServiceDigitalOcean is api.digitalocean.com.
	ServiceDigitalOcean = "digitalocean"
	// ServiceLinode is api.linode.com.
	ServiceLinode = "linode"
	// ServiceCloudflare is api.cloudflare.com and dash.cloudflare.com.
	ServiceCloudflare = "cloudflare"
)

// Hosts are the HTTPS names a started Internet dials. Anything else,
// and any port other than 443, fails with ErrUnknownHost.
func Hosts() []string {
	src := hostNames()
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func hostNames() []string {
	return []string{
		"github.com",
		"api.github.com",
		"login.microsoftonline.com",
		"management.azure.com",
		AKSHost,
		"api.digitalocean.com",
		"api.linode.com",
		"api.cloudflare.com",
		"dash.cloudflare.com",
	}
}
