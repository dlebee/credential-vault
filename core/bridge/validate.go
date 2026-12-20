package bridge

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/ports/biometric"
)

var (
	vaultNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	pluginIDRE  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	idRE        = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	cmdRE       = regexp.MustCompile(`^[a-z][A-Za-z0-9.]*$`)
	hostRE      = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?:[0-9]{1,5}$`)
)

func checkVault(name string) error {
	if !vaultNameRE.MatchString(name) {
		return errf("invalid vault name")
	}
	return nil
}

func checkPlugin(id string) error {
	if !pluginIDRE.MatchString(id) {
		return errf("invalid plugin id")
	}
	return nil
}

func checkMsgID(id string) error {
	if id == "" || len(id) > MaxIDBytes || !idRE.MatchString(id) {
		return errf("invalid id")
	}
	return nil
}

func checkCmd(cmd string) error {
	if cmd == "" || len(cmd) > MaxCmdBytes || !cmdRE.MatchString(cmd) {
		return errf("unknown command")
	}
	return nil
}

func checkReason(reason string) error {
	if reason == "" {
		return nil
	}
	if len(reason) > MaxReasonBytes {
		return errf("reason is too long")
	}
	if err := (biometric.Request{Reason: reason}).Validate(); err != nil {
		return errf("invalid reason")
	}
	return nil
}

func checkHost(host string) error {
	if host == "" || len(host) > MaxHostBytes || !hostRE.MatchString(host) {
		return errf("invalid host")
	}
	return nil
}

func checkFolder(dir string) error {
	if dir == "" || len(dir) > MaxFolderBytes {
		return errf("invalid folder")
	}
	if !filepath.IsAbs(dir) {
		return errf("folder must be an absolute path")
	}
	if strings.Contains(dir, "\x00") {
		return errf("invalid folder")
	}
	clean := filepath.Clean(dir)
	if clean != dir && clean+"/" != dir {
		// Accept a cleaned absolute path only.
		if !filepath.IsAbs(clean) {
			return errf("invalid folder")
		}
	}
	return nil
}

func checkRepoPart(s, what string, required bool) error {
	if s == "" {
		if required {
			return errf("invalid %s", what)
		}
		return nil
	}
	if len(s) > MaxRepoPartBytes {
		return errf("invalid %s", what)
	}
	if !utf8.ValidString(s) {
		return errf("invalid %s", what)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return errf("invalid %s", what)
		}
	}
	if strings.Contains(s, "..") || strings.ContainsAny(s, `\:`) {
		return errf("invalid %s", what)
	}
	return nil
}

func parseDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	if len(s) > 16 {
		return 0, errf("invalid duration")
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, errf("invalid duration")
	}
	return d, nil
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if len(s) > 40 {
		return time.Time{}, errf("invalid time")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339, s)
	}
	if err != nil {
		return time.Time{}, errf("invalid time")
	}
	return t.UTC(), nil
}

func checkFilter(s string) error {
	if s == "" {
		return nil
	}
	if len(s) > MaxFilterBytes || !utf8.ValidString(s) {
		return errf("invalid filter")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return errf("invalid filter")
		}
	}
	return nil
}

func durationString(d time.Duration) string {
	if d == 0 {
		return ""
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}

func timeString(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
