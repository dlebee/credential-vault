package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/ports/secretbridge"
	"github.com/dlebee/credential-vault/core/promptwords"
)

// errBridgeRead is what a plugin hears when a bridge's error is not one the
// bridge worded for it.
var errBridgeRead = errors.New("the secret could not be read")

var errSecretLimit = errors.New("that took too long: start again")

// chooseLabel is the secure prompt's extra button while a bridge is on and
// the prompter can show what there is to choose from.
func (e *Engine) chooseLabel() string {
	if _, ok := e.prompt.(prompt.Picker); !ok || e.secrets == nil || !e.secrets.On() {
		return ""
	}
	return "Choose from " + e.secrets.Name() + "…"
}

// throughBridge turns what the person gave in the secure prompt into the
// secret. Anything but a password manager's reference is the secret itself.
// For a reference the person approves that one read, named in the app's own
// words, and the bridge then reads it. The plugin sees neither the
// reference nor the value; via is the password manager's name for the log.
//
// value is wiped when it was a reference. The caller wipes what comes back.
func (e *Engine) throughBridge(ctx context.Context, vault, who string, value []byte) (secret []byte, via string, err error) {
	b := e.secrets
	if b == nil || !b.IsRef(value) {
		return value, "", nil
	}
	defer wipe(value)
	if !b.On() {
		// Saved as it is, the reference would only fail later as a token.
		return nil, b.Name(), errors.New("that is a " + b.Name() + " secret reference, and " + b.Name() + " is off in Settings → Integrations")
	}
	ref, err := b.Parse(value)
	if err != nil {
		return nil, b.Name(), err
	}
	from := " from the " + b.Name() + " vault “" + ref.Vault + "”"
	if ref.Account != "" {
		from += " of " + ref.Account
	}
	reason := "Read “" + ref.Field + "” of “" + ref.Item + "”" + from + " and give it to " + who + " in vault " + vault
	if utf8.RuneCountInString(reason) > biometric.MaxReasonLen {
		// A cut sentence would not name what is read.
		return nil, b.Name(), errors.New("that " + b.Name() + " reference is too long to name in the approval: use the IDs of its vault, item and field")
	}
	if err := e.Approve(ctx, vault, reason); err != nil {
		return nil, b.Name(), err
	}
	if err := e.mayRead(vault); err != nil {
		return nil, b.Name(), err
	}
	secret, err = b.Read(ctx, ref)
	if err != nil {
		wipe(secret)
		if ctx.Err() == nil && !errors.Is(err, secretbridge.ErrRead) {
			err = errBridgeRead
		}
		return nil, b.Name(), err
	}
	return secret, b.Name(), nil
}

// mayRead looks again after an approval: the vault may have been locked, or
// its log damaged, while the prompts were up. Nothing is read then.
func (e *Engine) mayRead(vault string) error {
	if e.session(vault) == nil {
		return errors.New("vault is locked")
	}
	if e.logHealthy(vault) != nil {
		return errors.New(logDamagedText)
	}
	return nil
}

// pickSecret has the person choose an item of the password manager in the
// app's own windows and approve reading it, and returns its secret. Nothing
// secret is read before the approval. The plugin hears of none of the names;
// via is the password manager's name for the log. A cancel in any window is
// prompt.ErrCancelled. The caller wipes what comes back.
func (e *Engine) pickSecret(ctx context.Context, vault, who string, want secretbridge.Kind) (secret []byte, via string, err error) {
	b := e.secrets
	picker, ok := e.prompt.(prompt.Picker)
	if b == nil || !ok {
		return nil, "", errBridgeRead
	}
	secret, err = e.pick(ctx, b, picker, vault, who, want)
	if err == nil {
		return secret, b.Name(), nil
	}
	wipe(secret)
	switch {
	case ctx.Err() != nil:
		err = ctx.Err()
	case errors.Is(err, prompt.ErrCancelled), errors.Is(err, errNotApproved), errors.Is(err, errPickRefused), errors.Is(err, secretbridge.ErrRead):
	default:
		err = errBridgeRead
	}
	return nil, b.Name(), err
}

// errPickRefused is wrapped by the engine's own refusals in pick, whose texts
// name nothing of the password manager's.
var errPickRefused = errors.New("not read")

func (e *Engine) pick(ctx context.Context, b secretbridge.Bridge, picker prompt.Picker, vault, who string, want secretbridge.Kind) ([]byte, error) {
	sub := "For " + who + " in vault " + vault
	p := b.Pick(ctx)
	defer p.Close()
	accounts, err := p.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	var account secretbridge.Account
	switch len(accounts) {
	case 0:
	case 1:
		account = accounts[0]
	default:
		req := prompt.PickRequest{Title: "Choose a " + b.Name() + " account", Sub: sub, Empty: "No accounts."}
		for _, a := range accounts {
			req.Rows = append(req.Rows, prompt.PickRow{Name: shownName(a.Name, listedName), Detail: promptwords.Name(a.Detail, listedName)})
		}
		i, err := picker.Pick(ctx, req)
		if err != nil {
			return nil, err
		}
		account = accounts[i]
	}
	items, err := p.Items(ctx, account, want)
	if err != nil {
		return nil, err
	}
	i, err := picker.Pick(ctx, itemList(b.Name(), sub, items, want))
	if err != nil {
		return nil, err
	}
	item := items[i]
	reason := pickReason(b.Name(), accountName(account, accounts), item, who, vault, want == secretbridge.SSHPrivateKey && item.SSHKey)
	if reason == "" {
		return nil, fmt.Errorf("%w: the names of the plugin and the vault are too long for the approval", errPickRefused)
	}
	if err := e.Approve(ctx, vault, reason); err != nil {
		return nil, err
	}
	if err := e.mayRead(vault); err != nil {
		return nil, fmt.Errorf("%w: %w", errPickRefused, err)
	}
	return p.ReadItem(ctx, account, item, want, func(ctx context.Context, fields []secretbridge.Field) (int, error) {
		what := "secret"
		req := prompt.PickRequest{Sub: sub, Empty: "No secrets."}
		for _, f := range fields {
			detail := promptwords.Name(f.Section, listedName)
			if f.File {
				what = "secret or file"
				detail = fileDetail(detail, f.Size)
			}
			req.Rows = append(req.Rows, prompt.PickRow{Name: shownName(f.Name, listedName), Detail: detail})
		}
		req.Title = "Choose which " + what + " of “" + shownName(item.Name, 60) + "”"
		return picker.Pick(ctx, req)
	})
}

// fileDetail is what a file's row says beside its name.
func fileDetail(section string, size int64) string {
	switch {
	case section != "":
		return "File · " + section
	case size >= 1000:
		return fmt.Sprintf("File · %d KB", (size+500)/1000)
	case size > 0:
		return fmt.Sprintf("File · %d bytes", size)
	}
	return "File"
}

// listedName is the most characters of a name in a window; longer ones are
// cut there anyway.
const listedName = 120

// shownName makes a name someone wrote in the password manager safe to show:
// nothing invisible, and no quotation mark that could end the app's own.
func shownName(s string, max int) string {
	if s = promptwords.Name(s, max); s == "" {
		return "(no name)"
	}
	return s
}

func itemList(manager, sub string, items []secretbridge.Item, want secretbridge.Kind) prompt.PickRequest {
	req := prompt.PickRequest{
		Title:     "Choose an item from " + manager,
		Sub:       sub,
		AllGroups: "All vaults",
		Empty:     manager + " has no items in this account.",
	}
	if want == secretbridge.SSHPrivateKey {
		req.Title = "Choose an SSH key from " + manager
	}
	// A vault is its ID: two can have the same name.
	names := map[string]string{}
	for _, i := range items {
		names[i.VaultID] = shownName(i.Vault, 60)
	}
	ids := slices.SortedFunc(maps.Keys(names), func(a, b string) int {
		return cmp.Or(cmp.Compare(strings.ToLower(names[a]), strings.ToLower(names[b])), cmp.Compare(a, b))
	})
	group := map[string]int{}
	for n, id := range ids {
		group[id] = n
		req.Groups = append(req.Groups, names[id])
	}
	for _, i := range items {
		detail := names[i.VaultID]
		if kind := promptwords.Name(i.Kind, 40); kind != "" {
			detail += " · " + kind
		}
		req.Rows = append(req.Rows, prompt.PickRow{Name: shownName(i.Name, listedName), Detail: detail, Group: group[i.VaultID]})
	}
	return req
}

// accountName is what the approval calls account: its address, with the email
// when another account has the same address.
func accountName(account secretbridge.Account, all []secretbridge.Account) string {
	for _, a := range all {
		if a.ID != account.ID && a.Name == account.Name && account.Detail != "" {
			return account.Detail + " at " + account.Name
		}
	}
	return account.Name
}

// pickReason is the approval's text. Long names are cut, visibly, until it
// fits; it is "" when even that does not help. onlyKey is for an SSH key item,
// of which nothing but the private key is read.
func pickReason(manager, account string, item secretbridge.Item, who, vault string, onlyKey bool) string {
	for max := 70; max >= 20; max -= 10 {
		from := "“" + shownName(item.Name, max) + "” from the " + manager + " vault “" + shownName(item.Vault, max) + "”"
		if account != "" {
			from += " of " + shownName(account, max)
		}
		reason := "Read " + from + " and give one secret or file of it to " + who + " in vault " + vault
		if onlyKey {
			reason = "Read the private key of " + from + " and give it to " + who + " in vault " + vault
		}
		if utf8.RuneCountInString(reason) <= biometric.MaxReasonLen {
			return reason
		}
	}
	return ""
}
