package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/dlebee/credential-vault/core/statemac"
)

// The person's order of the vaults. It is the order they are listed in, and
// when a tool on the computer can use one vault only, the first open vault in
// it whose switch is on is used.
//
// <root>/vault-order.json has the names and a MAC made with the state key. An
// order another program wrote is refused, and the vaults are then by name. The
// order needs no approval of its own: it grants nothing, it only picks among
// vaults the person already switched on and opened. The MAC keeps another
// program from picking. Before the first unlock the file cannot be checked; it
// is then used for the list on the screen, and no tool can use a vault yet.

const (
	orderFile  = "vault-order.json"
	orderLabel = "vault order"
	// KindVaultOrder is the audit entry of a changed order.
	KindVaultOrder = "vaults.order"
)

type orderRecord struct {
	Order []string `json:"order"`
	MAC   string   `json:"mac,omitempty"`
}

func orderData(names []string) []byte {
	return statemac.Fields(append([]string{orderLabel}, names...)...)
}

// vaultOrder is the order the person chose, or nil.
func (e *Engine) vaultOrder() []string {
	raw, err := os.ReadFile(e.statePath(orderFile))
	var rec orderRecord
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &rec) != nil {
		return nil
	}
	if e.keys == nil || !e.keys.HasKey() {
		return rec.Order
	}
	if rec.MAC == "" {
		_ = e.keys.Refuse("", orderFile, statemac.ErrMissing)
		return nil
	}
	if e.keys.Verify("", orderFile, orderFile, orderData(rec.Order), rec.MAC) != nil {
		return nil
	}
	return rec.Order
}

// inOrder sorts vaults the person's way. One that is not in the order, a new
// one, comes after the others, by name.
func (e *Engine) inOrder(names []string) []string {
	order := e.vaultOrder()
	at := func(v string) int {
		if i := slices.Index(order, v); i >= 0 {
			return i
		}
		return len(order)
	}
	out := slices.Clone(names)
	slices.Sort(out)
	slices.SortStableFunc(out, func(a, b string) int { return at(a) - at(b) })
	return out
}

// SetVaultOrder saves the order of the vaults. names has every vault once; one
// that was made or removed meanwhile does not matter. The person is asked only
// when nothing was unlocked since the app started, to load the state key.
func (e *Engine) SetVaultOrder(ctx context.Context, names []string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	list, err := e.vaults.List()
	if err != nil {
		return err
	}
	var all, order []string
	for _, v := range list {
		all = append(all, v.Name)
	}
	for _, n := range names {
		if slices.Contains(order, n) {
			return fmt.Errorf("engine: vault %q is in the order twice", n)
		}
		if slices.Contains(all, n) {
			order = append(order, n)
		}
	}
	for _, v := range e.inOrder(all) {
		if !slices.Contains(order, v) {
			order = append(order, v)
		}
	}
	mac := ""
	if e.keys != nil {
		if mac, err = e.keys.Seal(ctx, orderFile, orderData(order), "Change the order of your vaults"); err != nil {
			return err
		}
	}
	if err := e.writeOrder(order, mac); err != nil {
		return err
	}
	_ = e.vaults.Audit("", KindVaultOrder, map[string]string{"order": strings.Join(order, " ")})
	e.follow()
	e.emit(Event{Kind: EventList})
	return nil
}

func (e *Engine) writeOrder(order []string, mac string) error {
	raw, err := json.Marshal(orderRecord{Order: order, MAC: mac})
	if err != nil {
		return err
	}
	if err := hookupWrite(e.statePath(orderFile), raw); err != nil {
		return err
	}
	if e.keys != nil {
		e.keys.ClearRefused([]string{orderFile})
	}
	return nil
}

// orderDrop takes a vault that is gone out of the order, so a later one with
// its name starts last.
func (e *Engine) orderDrop(vault string) {
	if !e.canCheck() {
		return
	}
	order := e.vaultOrder()
	i := slices.Index(order, vault)
	if i < 0 {
		return
	}
	order = slices.Delete(order, i, i+1)
	mac := ""
	if e.keys != nil {
		var err error
		if mac, err = e.keys.Sum(orderFile, orderData(order)); err != nil {
			return
		}
	}
	if err := e.writeOrder(order, mac); err != nil {
		e.appendLog(LogLine{Vault: vault, Level: "error", Message: "the order of the vaults: " + err.Error()})
	}
}

// adoptOrder seals the order as it is on disk ("Trust changed files").
func (e *Engine) adoptOrder() (bool, error) {
	raw, err := os.ReadFile(e.statePath(orderFile))
	var rec orderRecord
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &rec) != nil ||
		(rec.MAC != "" && e.keys.Check(orderFile, orderData(rec.Order), rec.MAC) == nil) {
		return false, nil
	}
	mac, err := e.keys.Sum(orderFile, orderData(rec.Order))
	if err != nil {
		return false, err
	}
	return true, e.writeOrder(rec.Order, mac)
}
