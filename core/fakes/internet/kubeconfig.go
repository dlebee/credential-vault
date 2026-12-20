//go:build fakes

package internet

import (
	"encoding/base64"
	"fmt"
)

// kubeconfigYAML is a one-context kubeconfig whose server is https://host
// and whose user token is token. caPEM is embedded as certificate-authority-data.
func kubeconfigYAML(name, host, token string, caPEM []byte) string {
	ca := base64.StdEncoding.EncodeToString(caPEM)
	// Laid out the way az, doctl and kubectl write kubeconfigs: keys in
	// order, so list entries start with "- cluster:" and "- context:".
	return fmt.Sprintf(`apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: %s
    server: https://%s
  name: %s
contexts:
- context:
    cluster: %s
    user: %s
  name: %s
current-context: %s
kind: Config
preferences: {}
users:
- name: %s
  user:
    token: %s
`, ca, host, name, name, name, name, name, name, token)
}
