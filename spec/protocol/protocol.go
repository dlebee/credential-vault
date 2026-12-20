package protocol

import (
	"fmt"
	"regexp"
	"strconv"
)

const (
	// JSONRPCVersion is the only jsonrpc value this package accepts.
	JSONRPCVersion = "2.0"

	// ProtocolName is the protocol family this app speaks.
	ProtocolName = "cv.plugin"

	// ProtocolMajor is the major version this app speaks.
	ProtocolMajor = 1

	// ProtocolID is the protocol id of this app, "cv.plugin.v1".
	ProtocolID = "cv.plugin.v1"
)

const (
	// MethodStart is sent by the app when a vault is unlocked.
	MethodStart = "start"
	// MethodStop is sent by the app when a vault is locked.
	MethodStop = "stop"
	// MethodUI is sent by the app for a tab event. The result is a component tree.
	MethodUI = "ui"
	// MethodMerge is sent by the app so the plugin can rebuild a shared export.
	MethodMerge = "merge"

	// MethodDaemon is sent by the plugin to call one of its daemons.
	MethodDaemon = "daemon"
	// MethodExport is sent by the plugin to write a per-vault export.
	MethodExport = "export"
	// MethodAskHost is sent by the plugin to request a new outbound host.
	MethodAskHost = "askHost"
	// MethodAddTool is sent by the plugin to install one of its optional tools.
	MethodAddTool = "addTool"
	// MethodRemoveTool is sent by the plugin to take one of its optional
	// tools out of the vault. Its params have the same shape as addTool's.
	MethodRemoveTool = "removeTool"
	// MethodStore is sent by the plugin to read or write a small setting.
	MethodStore = "store"

	// MethodAudit is a plugin notification recorded in the audit log.
	MethodAudit = "audit"
	// MethodLog is a plugin notification written to the app log.
	MethodLog = "log"
)

// protocolIDPattern matches "<name>.v<major>". The name is dot-separated
// lowercase segments. The major version has no leading zero.
var protocolIDPattern = regexp.MustCompile(`^([a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)*)\.v([1-9][0-9]*)$`)

// Protocol is a parsed protocol id: a name and a major version.
type Protocol struct {
	// Name is the family, such as "cv.plugin".
	Name string
	// Major is the major version. A breaking change bumps it.
	Major int
}

// String returns the id, such as "cv.plugin.v1".
func (p Protocol) String() string {
	if p.Name == "" || p.Major <= 0 {
		return ""
	}
	return fmt.Sprintf("%s.v%d", p.Name, p.Major)
}

// ParseID parses a protocol id such as "cv.plugin.v1" into its name and
// major version. The version is the trailing ".v" and integer. A minor
// version is not part of the id.
func ParseID(id string) (Protocol, error) {
	if id == "" {
		return Protocol{}, fail("protocol id is empty")
	}
	if len(id) > MaxProtocolIDBytes {
		return Protocol{}, fail("protocol id is %d bytes, over the %d byte limit", len(id), MaxProtocolIDBytes)
	}
	match := protocolIDPattern.FindStringSubmatch(id)
	if match == nil {
		return Protocol{}, fail("protocol id %q is not a name and major version", id)
	}
	major, err := strconv.Atoi(match[2])
	if err != nil {
		return Protocol{}, fail("protocol id %q: major version: %w", id, err)
	}
	return Protocol{Name: match[1], Major: major}, nil
}

// Supports reports whether this app speaks the protocol id.
// A malformed id is not supported.
func Supports(id string) bool {
	parsed, err := ParseID(id)
	if err != nil {
		return false
	}
	return parsed.Name == ProtocolName && parsed.Major == ProtocolMajor
}

// IsAppMethod reports whether method is one the app calls on plugin.wasm.
func IsAppMethod(method string) bool {
	switch method {
	case MethodStart, MethodStop, MethodUI, MethodMerge:
		return true
	default:
		return false
	}
}

// IsPluginMethod reports whether method is a request plugin.wasm may call
// on the app. Audit and log are notifications, not requests.
func IsPluginMethod(method string) bool {
	switch method {
	case MethodDaemon, MethodExport, MethodAskHost, MethodAddTool, MethodRemoveTool, MethodStore:
		return true
	default:
		return false
	}
}

// IsNotificationMethod reports whether method is a plugin notification.
// Notifications have no id and no reply.
func IsNotificationMethod(method string) bool {
	return method == MethodAudit || method == MethodLog
}
