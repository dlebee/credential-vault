package whp

import (
	"encoding/json"
	"io"

	"github.com/dlebee/credential-vault/guest/agent"
)

// statusMax is the most bytes read of the guest agent's status reply. A
// guest that answers without end would otherwise fill the memory of the
// process that holds every open vault.
const statusMax = 1 << 20

// readStatus reads one status reply, and no more than statusMax of it.
func readStatus(r io.Reader) (agent.Status, error) {
	var st agent.Status
	if err := json.NewDecoder(io.LimitReader(r, statusMax)).Decode(&st); err != nil {
		return agent.Status{}, err
	}
	return st, nil
}
