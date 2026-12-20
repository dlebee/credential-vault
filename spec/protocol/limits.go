package protocol

// Size limits for cv.plugin.v1 messages. Decode refuses anything over
// MaxMessageBytes. The other limits keep individual fields small enough
// that one message cannot smuggle an unbounded string inside that cap.
const (
	// MaxMessageBytes is the maximum encoded size of one JSON-RPC message.
	MaxMessageBytes = 1 << 20 // 1 MiB

	// MaxContentBytes is the maximum decoded size of one contentBase64 value.
	MaxContentBytes = 512 << 10 // 512 KiB

	// MaxStoreValueBytes is the maximum size of one store value.
	// Store is for small settings, not files.
	MaxStoreValueBytes = 64 << 10 // 64 KiB

	// MaxJSONDepth is the deepest nested array or object accepted.
	// This is a decode guard, not the component-tree depth limit.
	MaxJSONDepth = 256

	// MaxIDBytes is the maximum length of a string JSON-RPC id.
	MaxIDBytes = 256

	// MaxMethodBytes is the maximum length of a method name.
	MaxMethodBytes = 128

	// MaxTextBytes is the maximum length of a log message, an audit event,
	// an askHost reason, or one audit field value.
	MaxTextBytes = 16 << 10 // 16 KiB

	// MaxNameBytes is the maximum length of a vault name, daemon name,
	// host, store key, channel address, or export path.
	MaxNameBytes = 1024

	// MaxValueBytes is the maximum length of one submitted form string.
	MaxValueBytes = 4096

	// MaxValueList is the maximum number of strings in one submitted value
	// or one variable.
	MaxValueList = 256

	// MaxRows is the maximum number of selected row ids in a ui select event.
	// It matches the component set's table row cap.
	MaxRows = 1000

	// MaxProtocolIDBytes is the maximum length of a protocol id string.
	MaxProtocolIDBytes = 128
)
