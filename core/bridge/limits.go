package bridge

import "time"

const (
	// ProtocolID is the UI protocol this package speaks.
	ProtocolID = "cv.ui.v1"

	// MaxMessageBytes is the largest UI-to-app or app-to-UI JSON object.
	MaxMessageBytes = 1 << 20
	// MaxJSONDepth is the deepest nested object or array accepted.
	MaxJSONDepth = 32
	// MaxIDBytes is the longest command id.
	MaxIDBytes = 64
	// MaxCmdBytes is the longest command name.
	MaxCmdBytes = 64
	// MaxReasonBytes is a byte cap before the biometric reason check.
	MaxReasonBytes = 1200
	// MaxFolderBytes is the longest development-folder path.
	MaxFolderBytes = 1024
	// MaxRepoPartBytes is the longest owner, repository, path, or tag.
	MaxRepoPartBytes = 200
	// MaxHostBytes is the longest rule host:port.
	MaxHostBytes = 260
	// MaxFilterBytes is the longest audit plugin or kind filter.
	MaxFilterBytes = 128
	// MaxPlans is how many unused install plans the bridge keeps.
	MaxPlans = 32
	// MaxAuditLimit is the largest audit page the UI may ask for.
	MaxAuditLimit = 500
	// DefaultAuditLimit is used when the UI omits limit.
	DefaultAuditLimit = 100
	// commandWait is how long a command that does not wait on the user
	// may run. Commands in waitsOnUser have no timeout.
	commandWait = 2 * time.Minute
	// MaxInFlight is how many UI commands the bridge handles at once.
	MaxInFlight = 4
	// MaxQueued is how many extra commands may wait for a worker.
	MaxQueued = 32
)
