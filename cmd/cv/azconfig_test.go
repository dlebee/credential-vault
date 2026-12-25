package main

import "testing"

func TestAZConfig(t *testing.T) {
	const ours = "collect_telemetry = false\nencrypt_token_cache = false\n" + azCoreMore
	for name, tc := range map[string]struct{ mine, want string }{
		"none": {"", "[core]\n" + ours + "[auto-upgrade]\nenable = no\n"},
		"kept and dropped": {
			"[cloud]\nname = AzureChinaCloud\n\n[core]\noutput = table\nencrypt_token_cache = true\n  yes\ncollect_telemetry=yes\nenable_broker_on_windows = true\n[defaults]\ngroup = rg\n[auto-upgrade]\nenable = yes\n",
			"[core]\n" + ours + "output = table\n[defaults]\ngroup = rg\n[auto-upgrade]\nenable = no\n",
		},
	} {
		if got := string(azConfig([]byte(tc.mine))); got != tc.want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, tc.want)
		}
	}
}
