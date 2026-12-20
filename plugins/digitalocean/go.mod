module github.com/dlebee/credential-vault/plugins/digitalocean

go 1.26.0

require (
	github.com/dlebee/credential-vault v0.0.0
	github.com/extism/go-pdk v1.1.3
)

require (
	github.com/tetratelabs/wazero v1.9.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace github.com/dlebee/credential-vault => ../..
