module github.com/dlebee/credential-vault/plugins/kubernetes

go 1.26.0

require (
	github.com/dlebee/credential-vault v0.0.0
	github.com/extism/go-pdk v1.1.3
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/klauspost/compress v1.21.0 // indirect
	github.com/tetratelabs/wazero v1.9.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/dlebee/credential-vault => ../..
