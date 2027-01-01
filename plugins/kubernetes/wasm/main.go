//go:build wasip1

// Command wasm is the Kubernetes plugin.wasm. It draws the cluster tab
// and the Add clusters picker, and talks to kubed through the app.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	varVault    = "vault"
	varExports  = "exports"
	varChannel  = "channel"
	varScreen   = "screen"
	varStatus   = "status"
	varLevel    = "level"
	varClusters = "clusters"
	varDiscover = "discover"
	varPicked   = "picked"
	varFilter   = "filter"
	varProgress = "progress"
	varError    = "error"
	varSelected = "selected"
	varJob      = "job"
	varFrom     = "from"
	// varExported is the last kubeconfig written for this vault (without
	// its marker line) and varExportName its export name, so stop can
	// mark it locked without asking the daemon.
	varExported   = "exported"
	varExportName = "exportName"
	varSharedOff  = "sharedOff"
	// varMac is the app's "kubectl on this Mac" hookup: on, off, conflict,
	// or empty when it could not be read. varMacFile/varMacOriginal are
	// the paths it reports.
	varMac         = "mac"
	varMacFile     = "macFile"
	varMacOriginal = "macOriginal"
	varMacOwner    = "macOwner"
	varMacOwn      = "macOwn" // set when each vault has its own switch
	varK9s         = "k9s"

	screenHome = "home"
	screenAdd  = "add"
	screenBusy = "busy"
)

var nextID atomic.Int64

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

type clusterRow struct {
	Name     string `json:"name"`
	Where    string `json:"where"`
	Version  string `json:"version"`
	LastUsed string `json:"lastUsed"`
	// Insecure: the cluster's kubeconfig turns the check of its server's
	// certificate off.
	Insecure bool `json:"insecure"`
	// CertUnconfirmed: and nobody has approved that yet, so kubed does
	// not use the cluster.
	CertUnconfirmed bool `json:"certUnconfirmed"`
}

// certNotCheckedNote is shown beside a cluster whose kubeconfig has
// insecure-skip-tls-verify.
const certNotCheckedNote = "server certificate not checked"

// certUnconfirmedNote is shown instead when that was never approved (the
// app closed before the approval, say): kubed does not use the cluster.
const certUnconfirmedNote = "server certificate not checked and not approved: remove it and add it again"

// certNotShown is why a cluster with the certificate check off is taken
// out again when the vault did not ask about its address.
const certNotShown = "its server certificate is not checked, and its address is already allowed, so nothing asked you about that. Remove the cluster or the rule that allows this address first, or use a kubeconfig that checks the certificate"

type discovered struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Group   string `json:"group"`
	Where   string `json:"where"`
	Version string `json:"version"`
	Region  string `json:"region"`
	InVault bool   `json:"inVault"`
}

// source is one plugin that lists clusters, as kubed reports it.
type source struct {
	Plugin   string `json:"plugin"`
	Title    string `json:"title"`
	SignedIn bool   `json:"signedIn"`
	Error    string `json:"error"`
	Note     string `json:"note"`
	Count    int    `json:"count"`
}

type discoverDoc struct {
	Sources  []source     `json:"sources"`
	Clusters []discovered `json:"clusters"`
	Notes    []string     `json:"notes"`
}

// start remembers the kubectl channel and writes the vault kubeconfig.
//
//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("start params: %w", err))
	}
	ch, ok := params.Channels["kubectl"]
	if !ok {
		return fail(fmt.Errorf("start: channel kubectl is missing"))
	}
	raw, err := json.Marshal(ch)
	if err != nil {
		return fail(err)
	}
	pdk.SetVar(varVault, []byte(params.Vault))
	pdk.SetVar(varExports, []byte(params.Exports))
	pdk.SetVar(varChannel, raw)
	pdk.SetVar(varScreen, []byte(screenHome))
	if v, _ := storeGet(storeSharedOff); v == "1" {
		pdk.SetVar(varSharedOff, []byte("1"))
	} else {
		pdk.SetVar(varSharedOff, nil)
	}
	if err := refresh(); err != nil {
		pdk.SetVar(varLevel, []byte("warning"))
		pdk.SetVar(varStatus, []byte(err.Error()))
	}
	if err := writeExport(); err != nil {
		pdk.SetVar(varError, []byte(err.Error()))
	}
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

// stop clears remembered state.
//
//go:wasmexport stop
func stop() int32 {
	// The vault is locking: mark its kubeconfig locked, so the shared
	// kube/config drops its clusters. Its own file keeps them.
	if body, name := pdk.GetVar(varExported), string(pdk.GetVar(varExportName)); len(body) > 0 && name != "" && string(pdk.GetVar(varSharedOff)) != "1" {
		_ = exportFile(name, []byte(sharedMarker(markerLocked)+string(body)))
	}
	for _, k := range []string{varVault, varExports, varChannel, varScreen, varStatus, varLevel, varClusters, varDiscover, varPicked, varFilter, varFrom, varProgress, varError, varSelected, varJob, varExported, varExportName, varSharedOff, varMac, varMacFile, varMacOriginal, varMacOwner, varMacOwn} {
		pdk.SetVar(k, nil)
	}
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

// ui returns the Kubernetes tab for one event.
//
//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	if err := pdk.InputJSON(&ev); err != nil {
		return fail(fmt.Errorf("ui params: %w", err))
	}
	// Only the user's own actions clear the last error. A refresh (open)
	// or a job note must not wipe what a finished job just reported.
	switch ev.Kind {
	case protocol.UIClick, protocol.UISubmit, protocol.UIFile:
		pdk.SetVar(varError, nil)
	}
	if err := handleUI(ev); err != nil {
		pdk.SetVar(varError, []byte(err.Error()))
	}
	tree := view()
	if err := pdk.OutputJSON(tree); err != nil {
		return fail(err)
	}
	return 0
}

// merge builds the shared kube/config from every vault's file.
//
//go:wasmexport merge
func merge() int32 {
	var params protocol.MergeParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("merge params: %w", err))
	}
	files := map[string][]byte{}
	for vault, enc := range params.Files {
		raw, err := protocol.DecodeContent(enc)
		if err != nil {
			return fail(err)
		}
		if !inShared(raw) {
			continue // locked, or its switch is off
		}
		files[vault] = raw
	}
	merged := mergeKubeconfigs(files)
	out := protocol.MergeResult{ContentBase64: base64.StdEncoding.EncodeToString(merged)}
	if err := pdk.OutputJSON(out); err != nil {
		return fail(err)
	}
	return 0
}

func handleUI(ev protocol.UIParams) error {
	switch ev.Kind {
	case protocol.UIOpen:
		if string(pdk.GetVar(varScreen)) == screenBusy {
			return pollJob()
		}
		if string(pdk.GetVar(varScreen)) == screenAdd {
			return nil
		}
		return refresh()
	case protocol.UINotify:
		return handleNotify(ev)
	case protocol.UIToggle:
		if ev.ID == "shared-kube" && ev.On != nil {
			return setSharedOn(*ev.On)
		}
		if ev.ID == "kube-on-mac" && ev.On != nil {
			op := "off"
			if *ev.On {
				op = "on"
			}
			return macHookup(op)
		}
		return nil
	case protocol.UISelect:
		raw, _ := json.Marshal(ev.Rows)
		switch ev.ID {
		case "clusters":
			pdk.SetVar(varSelected, raw)
		case "add-table":
			pdk.SetVar(varPicked, raw)
		}
		return nil
	case protocol.UIClick:
		return handleClick(ev.ID)
	case protocol.UISubmit:
		return handleSubmit(ev)
	case protocol.UIFile:
		if ev.ID != "import-kubeconfig" {
			return fmt.Errorf("unknown file pick %s", ev.ID)
		}
		return importFile(ev)
	default:
		return nil
	}
}

func handleClick(id string) error {
	switch id {
	case "add-k9s":
		// k9s is an optional tool of this plugin: the app downloads it,
		// asks Touch ID, and puts it in the vault, where every shell has it.
		if err := addTool("k9s"); err != nil {
			return err
		}
		return refresh()
	case "remove-k9s":
		// Takes k9s out of the vault (Touch ID); kubectl and clusters stay.
		if err := toolCall(protocol.MethodRemoveTool, "k9s"); err != nil {
			return err
		}
		return refresh()
	case "add-clusters":
		pdk.SetVar(varFrom, nil)
		return startDiscover("")
	case "refresh-discover":
		return startDiscover(string(pdk.GetVar(varFrom)))
	case "cancel-add":
		pdk.SetVar(varScreen, []byte(screenHome))
		return refresh()
	case "add-picked":
		return startAdd(pickedClusterIDs())
	case "remove-clusters":
		names := selectedRows()
		if len(names) == 0 {
			return fmt.Errorf("no clusters selected")
		}
		raw, err := daemonCall("removeClusters", map[string]any{"names": names})
		if err != nil {
			return err
		}
		_ = audit("removed clusters", map[string]string{"count": fmt.Sprintf("%d", len(names))})
		// Addresses no remaining cluster uses lose their rule, so the
		// vault stops reaching them and a re-add asks Touch ID again.
		var removed struct {
			UnusedHosts []string `json:"unusedHosts"`
		}
		if json.Unmarshal(raw, &removed) == nil && len(removed.UnusedHosts) > 0 {
			if err := dropHosts(removed.UnusedHosts); err != nil {
				pdk.SetVar(varStatus, []byte("removed, but its address rule stays: "+err.Error()))
			}
		}
		pdk.SetVar(varSelected, []byte("[]"))
		if err := refresh(); err != nil {
			return err
		}
		return writeExport()
	case "fix-kubectl":
		return refresh()
	default:
		// Source chips: from-all, or from-<plugin id> asks only that plugin.
		if from, ok := strings.CutPrefix(id, "from-"); ok {
			if from == "all" {
				from = ""
			}
			pdk.SetVar(varFrom, []byte(from))
			return startDiscover(from)
		}
		return nil
	}
}

// startDiscover asks kubed to list clusters from every plugin that lists
// them, or only from one.
func startDiscover(from string) error {
	pdk.SetVar(varScreen, []byte(screenBusy))
	if from == "" {
		pdk.SetVar(varProgress, []byte("Asking the plugins in this vault for clusters"))
	} else {
		pdk.SetVar(varProgress, []byte("Asking "+sourceTitle(from)+" for clusters"))
	}
	pdk.SetVar(varJob, []byte("discover"))
	params := map[string]any{}
	if from != "" {
		params["from"] = from
	}
	if _, err := daemonCall("discover", params); err != nil {
		pdk.SetVar(varScreen, []byte(screenHome))
		pdk.SetVar(varJob, nil)
		return err
	}
	return nil
}

func sourceTitle(plugin string) string {
	for _, s := range loadDiscover().Sources {
		if s.Plugin == plugin {
			return s.Title
		}
	}
	return plugin
}

// startAdd asks kubed to fetch and store the picked clusters.
func startAdd(ids []string) error {
	if len(ids) == 0 {
		return fmt.Errorf("no clusters picked")
	}
	pdk.SetVar(varScreen, []byte(screenBusy))
	pdk.SetVar(varProgress, []byte(fmt.Sprintf("Adding %d cluster%s", len(ids), plural(len(ids)))))
	pdk.SetVar(varJob, []byte("add"))
	if _, err := daemonCall("addClusters", map[string]any{"ids": ids}); err != nil {
		pdk.SetVar(varScreen, []byte(screenAdd))
		pdk.SetVar(varJob, nil)
		return err
	}
	return nil
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func handleSubmit(ev protocol.UIParams) error {
	return nil
}

func importFile(ev protocol.UIParams) error {
	if ev.ContentBase64 == nil {
		return fmt.Errorf("import: missing file")
	}
	pdk.SetVar(varScreen, []byte(screenBusy))
	pdk.SetVar(varProgress, []byte("Importing kubeconfig"))
	pdk.SetVar(varJob, []byte("import"))
	if _, err := daemonCall("importKubeconfig", map[string]any{"contentBase64": *ev.ContentBase64}); err != nil {
		pdk.SetVar(varScreen, []byte(screenHome))
		pdk.SetVar(varJob, nil)
		return err
	}
	return nil
}

func handleNotify(ev protocol.UIParams) error {
	switch ev.Name {
	case "discoverDone":
		if !jobPending("discover") {
			return nil
		}
		return applyDiscover(ev.Params)
	case "addDone":
		if !jobPending("add") {
			return nil
		}
		return applyAdded(ev.Params, "added cluster ")
	case "importDone":
		if !jobPending("import") {
			return nil
		}
		return applyAdded(ev.Params, "imported cluster ")
	default:
		return nil
	}
}

func pollJob() error {
	raw, err := daemonCall("jobStatus", nil)
	if err != nil {
		return err
	}
	var st struct {
		Busy   bool            `json:"busy"`
		Kind   string          `json:"kind"`
		Error  string          `json:"error"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if st.Busy {
		return nil
	}
	if !jobPending(st.Kind) {
		return nil
	}
	params, _ := json.Marshal(map[string]any{
		"kind":   st.Kind,
		"error":  st.Error,
		"result": json.RawMessage(st.Result),
	})
	switch st.Kind {
	case "discover":
		return applyDiscover(params)
	case "add":
		return applyAdded(params, "added cluster ")
	case "import":
		return applyAdded(params, "imported cluster ")
	default:
		return nil
	}
}

// jobPending reports whether the screen is waiting for this job's result.
func jobPending(kind string) bool {
	return kind != "" && string(pdk.GetVar(varScreen)) == screenBusy && string(pdk.GetVar(varJob)) == kind
}

func applyDiscover(raw json.RawMessage) error {
	var note struct {
		Error  string          `json:"error"`
		Result json.RawMessage `json:"result"`
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &note)
	}
	pdk.SetVar(varJob, nil)
	pdk.SetVar(varProgress, nil)
	if note.Error != "" {
		pdk.SetVar(varScreen, []byte(screenHome))
		return fmt.Errorf("%s", note.Error)
	}
	docRaw := note.Result
	if len(docRaw) == 0 {
		docRaw = raw
	}
	var doc discoverDoc
	if err := json.Unmarshal(docRaw, &doc); err != nil {
		pdk.SetVar(varScreen, []byte(screenHome))
		return err
	}
	body, _ := json.Marshal(doc)
	pdk.SetVar(varDiscover, body)
	pdk.SetVar(varPicked, []byte("[]"))
	pdk.SetVar(varFilter, []byte("all"))
	pdk.SetVar(varScreen, []byte(screenAdd))
	return nil
}

func applyAdded(raw json.RawMessage, auditPrefix string) error {
	var note struct {
		Error  string `json:"error"`
		Result struct {
			Added []struct {
				Name string `json:"name"`
				Host string `json:"host"`
				Via  string `json:"via"`
				// "true" when the kubeconfig has insecure-skip-tls-verify.
				CertNotChecked string `json:"certNotChecked"`
			} `json:"added"`
			Failed []string `json:"failed"`
		} `json:"result"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &note); err != nil {
			pdk.SetVar(varScreen, []byte(screenHome))
			pdk.SetVar(varJob, nil)
			return err
		}
	}
	// Clear the pending job before Touch ID so a later notify or poll
	// cannot apply the same result a second time.
	pdk.SetVar(varJob, nil)
	pdk.SetVar(varProgress, nil)
	if note.Error != "" {
		pdk.SetVar(varScreen, []byte(screenHome))
		_ = refresh()
		return fmt.Errorf("%s", note.Error)
	}
	// Touch ID for every new cluster address. A long list is shown in the
	// app's review window first, then one Touch ID; where that window
	// cannot be shown, the vault asks in parts and a later part may be
	// refused. A cluster whose address was not allowed is taken out again,
	// so nothing is left half-added.
	var dropped, notAdded []string
	var lastDecline error
	if len(note.Result.Added) > 0 {
		hosts := make([]string, 0, len(note.Result.Added))
		names := make([]string, 0, len(note.Result.Added))
		via := map[string]string{}
		var unchecked []string
		for _, c := range note.Result.Added {
			hosts = append(hosts, c.Host)
			names = append(names, c.Name)
			if c.CertNotChecked == "true" {
				unchecked = append(unchecked, c.Name)
			}
			if c.Via != "" {
				via[c.Host] = c.Via
			}
		}
		reason := addReason(names, unchecked)
		kept := names
		asked, err := askHosts(hosts, reason, via)
		if err != nil {
			// Some parts may have been approved before one was refused:
			// keep only the clusters whose address the vault allowed.
			kept = nil
			for _, c := range note.Result.Added {
				if asked[askKey(c.Host)] {
					kept = append(kept, c.Name)
				} else {
					dropped = append(dropped, c.Name)
				}
			}
			_, _ = daemonCall("removeClusters", map[string]any{"names": dropped})
			lastDecline = err
		}
		// A cluster with the certificate check off is used only when its
		// own address was in an approval, which then carried the warning.
		// The vault does not ask about an address it already allows, so
		// for such a cluster nothing was shown: it is taken out again.
		if len(unchecked) > 0 {
			isKept := map[string]bool{}
			for _, n := range kept {
				isKept[n] = true
			}
			waiting := map[string]string{} // name -> address, nothing shown yet
			for _, c := range note.Result.Added {
				if isKept[c.Name] && c.CertNotChecked == "true" && !asked[askKey(c.Host)] {
					waiting[c.Name] = c.Host
				}
			}
			again, refused := askAgain(waiting, via)
			var confirmed, unshown []string
			kept = nil
			for _, c := range note.Result.Added {
				switch {
				case !isKept[c.Name]:
				case c.CertNotChecked != "true":
					kept = append(kept, c.Name)
				case asked[askKey(c.Host)] || again[askKey(c.Host)]:
					kept = append(kept, c.Name)
					confirmed = append(confirmed, c.Name)
				default:
					unshown = append(unshown, c.Name)
					if refused[askKey(c.Host)] {
						notAdded = append(notAdded, c.Name+": its server certificate is not checked, and that was not approved")
					} else {
						notAdded = append(notAdded, c.Name+": "+certNotShown)
					}
				}
			}
			if len(unshown) > 0 {
				_, _ = daemonCall("removeClusters", map[string]any{"names": unshown})
			}
			if len(confirmed) > 0 {
				if _, err := daemonCall("confirmClusters", map[string]any{"names": confirmed}); err != nil {
					notAdded = append(notAdded, strings.Join(confirmed, ", ")+": "+err.Error())
				}
			}
		}
		for _, n := range kept {
			_ = audit(auditPrefix+n, map[string]string{"cluster": n})
		}
	}
	// What was left out, each by name with its reason: clusters and
	// contexts kubed could not use, and those taken out again above.
	if notAdded = append(note.Result.Failed, notAdded...); len(notAdded) > 0 {
		lead := "Not added: "
		if strings.HasPrefix(auditPrefix, "imported") {
			lead = "Not imported: "
		}
		pdk.SetVar(varError, []byte(lead+strings.Join(notAdded, "; ")))
	}
	pdk.SetVar(varScreen, []byte(screenHome))
	if err := refresh(); err != nil {
		return err
	}
	if err := writeExport(); err != nil {
		return err
	}
	if len(dropped) > 0 {
		return fmt.Errorf("%v: dropped %s", lastDecline, strings.Join(dropped, ", "))
	}
	return nil
}

// askAgain is for new clusters with the certificate check off whose
// address the vault already allowed, so that no approval named them.
// Where no other cluster of the vault uses the address, an earlier rule
// of this plugin may be all that allows it (one kept after the plugin was
// removed and added again, say): that rule is given back and the address
// asked for again, now with the warning. An address another cluster uses
// keeps its rule and is not asked again. It returns the addresses the
// person approved this time and those the person refused, keyed as
// askKey gives them.
func askAgain(waiting map[string]string, via map[string]string) (approved, refused map[string]bool) {
	if len(waiting) == 0 {
		return nil, nil
	}
	list, err := daemonCall("listClusters", nil)
	if err != nil {
		return nil, nil
	}
	var doc struct {
		Clusters []struct {
			Name string `json:"name"`
			Host string `json:"host"`
		} `json:"clusters"`
	}
	if json.Unmarshal(list, &doc) != nil {
		return nil, nil
	}
	inUse := map[string]bool{}
	for _, c := range doc.Clusters {
		if _, isNew := waiting[c.Name]; !isNew {
			inUse[askKey(c.Host)] = true
		}
	}
	var hosts, names []string
	seen := map[string]bool{}
	for _, c := range doc.Clusters {
		host, isNew := waiting[c.Name]
		if !isNew || inUse[askKey(host)] {
			continue
		}
		names = append(names, c.Name)
		if !seen[askKey(host)] {
			seen[askKey(host)] = true
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 || dropHosts(hosts) != nil {
		return nil, nil
	}
	from := map[string]string{}
	for _, h := range hosts {
		if v := via[h]; v != "" {
			from[h] = v
		}
	}
	// A refusal leaves the address without a rule and the clusters out.
	approved, err = askHosts(hosts, addReason(names, names), from)
	if err != nil {
		refused = map[string]bool{}
		for _, h := range hosts {
			if !approved[askKey(h)] {
				refused[askKey(h)] = true
			}
		}
	}
	return approved, refused
}

// addReason is the plugin's words in the approval for new clusters'
// addresses. For a cluster whose kubeconfig has insecure-skip-tls-verify
// they start by saying that its server's certificate will not be checked:
// the cluster's token then goes to whoever answers at that address. The
// warning comes first and is short, because the app cuts long words from
// the end when a prompt is full of addresses.
func addReason(names, unchecked []string) string {
	reason := "Add cluster " + names[0]
	if len(names) > 1 {
		reason = fmt.Sprintf("Add %d clusters", len(names))
	}
	if len(unchecked) == 0 {
		return reason
	}
	if len(names) == 1 {
		return "Server certificate NOT checked. " + reason
	}
	reason = fmt.Sprintf("Server certificate NOT checked for %d of %d. %s. Not checked: ", len(unchecked), len(names), reason)
	for i, n := range unchecked {
		if i > 0 && len(reason)+len(n) > 200 {
			return reason + fmt.Sprintf(", and %d more", len(unchecked)-i)
		}
		if i > 0 {
			reason += ", "
		}
		reason += n
	}
	return reason
}

func refresh() error {
	_ = macHookup("get") // the switch is hidden when this fails
	st, err := daemonCall("status", nil)
	if err != nil {
		pdk.SetVar(varLevel, []byte("error"))
		pdk.SetVar(varStatus, []byte(err.Error()))
		return err
	}
	var status struct {
		Text  string `json:"text"`
		Level string `json:"level"`
		K9s   bool   `json:"k9s"`
	}
	if err := json.Unmarshal(st, &status); err != nil {
		return err
	}
	if status.K9s {
		pdk.SetVar(varK9s, []byte("1"))
	} else {
		pdk.SetVar(varK9s, nil)
	}
	if status.Level == "" {
		status.Level = "ready"
	}
	pdk.SetVar(varLevel, []byte(status.Level))
	pdk.SetVar(varStatus, []byte(status.Text))
	list, err := daemonCall("listClusters", nil)
	if err != nil {
		return err
	}
	var doc struct {
		Clusters []clusterRow `json:"clusters"`
	}
	if err := json.Unmarshal(list, &doc); err != nil {
		return err
	}
	raw, _ := json.Marshal(doc.Clusters)
	pdk.SetVar(varClusters, raw)
	return nil
}

func writeExport() error {
	var ch protocol.Channel
	if err := json.Unmarshal(pdk.GetVar(varChannel), &ch); err != nil {
		return fmt.Errorf("channel: %w", err)
	}
	vault := string(pdk.GetVar(varVault))
	result, err := daemonCall("exportConfig", map[string]any{
		"vault":   vault,
		"address": ch.Address,
		"ca":      ch.CA,
		"cert":    ch.Cert,
		"key":     ch.Key,
	})
	if err != nil {
		return err
	}
	var exp struct {
		Kubeconfig string `json:"kubeconfig"`
		Name       string `json:"name"`
	}
	if err := json.Unmarshal(result, &exp); err != nil {
		return err
	}
	if exp.Name == "" {
		exp.Name = "kube/" + vault + ".config"
	}
	pdk.SetVar(varExported, []byte(exp.Kubeconfig))
	pdk.SetVar(varExportName, []byte(exp.Name))
	state := markerOpen
	if string(pdk.GetVar(varSharedOff)) == "1" {
		state = markerOff
	}
	return exportFile(exp.Name, []byte(sharedMarker(state)+exp.Kubeconfig))
}

// The first line of each vault's kubeconfig says whether the shared
// kube/config lists its clusters: open (the vault is unlocked and its
// switch is on), locked, or off (switched off). kubectl reads it as a
// comment; merge reads it to choose.
const (
	markerPrefix = "# cv-shared: "
	markerOpen   = "open"
	markerLocked = "locked"
	markerOff    = "off"

	storeSharedOff = "shared-kubeconfig-off"
)

func sharedMarker(state string) string { return markerPrefix + state + "\n" }

// inShared reports whether a vault's file belongs in the shared file.
// Files from before the marker count as open.
func inShared(raw []byte) bool {
	first, _, _ := strings.Cut(string(raw), "\n")
	state, ok := strings.CutPrefix(strings.TrimSpace(first), strings.TrimSpace(markerPrefix))
	if !ok {
		return true
	}
	return strings.TrimSpace(state) == markerOpen
}

func setSharedOn(on bool) error {
	v := "1"
	if on {
		v = ""
	}
	if err := storeSet(storeSharedOff, v); err != nil {
		return err
	}
	if on {
		pdk.SetVar(varSharedOff, nil)
	} else {
		pdk.SetVar(varSharedOff, []byte("1"))
	}
	return writeExport()
}

func storeGet(key string) (string, error) {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodStore, protocol.StoreParams{Op: protocol.StoreGet, Key: key})
	if err != nil {
		return "", err
	}
	reply, err := callHost(req)
	if err != nil {
		return "", err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return "", err
	}
	resp, err := msg.Response()
	if err != nil {
		return "", err
	}
	if resp.Error != nil {
		return "", nil
	}
	var result struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		var s string
		if err2 := json.Unmarshal(resp.Result, &s); err2 == nil {
			return s, nil
		}
		return "", err
	}
	return result.Value, nil
}

func storeSet(key, value string) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodStore, protocol.StoreParams{Op: protocol.StoreSet, Key: key, Value: &value})
	if err != nil {
		return err
	}
	reply, err := callHost(req)
	if err != nil {
		return err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return err
	}
	resp, err := msg.Response()
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return fmt.Errorf("store: %s", resp.Error.Message)
	}
	return nil
}

func view() map[string]any {
	screen := string(pdk.GetVar(varScreen))
	if screen == "" {
		screen = screenHome
	}
	switch screen {
	case screenAdd:
		return addView()
	case screenBusy:
		return busyView()
	default:
		return homeView()
	}
}

func homeView() map[string]any {
	level := string(pdk.GetVar(varLevel))
	if level == "" {
		level = "warning"
	}
	status := string(pdk.GetVar(varStatus))
	if status == "" {
		status = "kubed has not been asked"
	}
	st := map[string]any{"level": level, "text": status}
	if level == "error" {
		st["fixId"] = "fix-kubectl"
	}
	rows := clusterRows()
	tableRows := make([]any, 0, len(rows))
	for _, r := range rows {
		ver := r.Version
		if ver == "" {
			ver = "—"
		}
		where := r.Where
		if r.CertUnconfirmed {
			where = strings.TrimPrefix(where+" · "+certUnconfirmedNote, " · ")
		} else if r.Insecure {
			where = strings.TrimPrefix(where+" · "+certNotCheckedNote, " · ")
		}
		tableRows = append(tableRows, map[string]any{
			"id": r.Name,
			"cells": map[string]any{
				"cluster": r.Name,
				"where":   where,
				"version": ver,
			},
		})
	}
	vault := string(pdk.GetVar(varVault))
	count := fmt.Sprintf("%d cluster%s in %s's kubeconfig.", len(rows), plural(len(rows)), vault)
	if len(rows) == 0 {
		count = "No clusters in " + vault + "'s kubeconfig yet. Add them from the plugins that list clusters, or import a kubeconfig."
	}
	// Use: what to run and where the kubeconfig is. Clusters: the list.
	use := []any{
		map[string]any{"row": []any{
			map[string]any{"button": map[string]any{"id": "add-clusters", "label": "Add clusters"}},
			map[string]any{"filePick": map[string]any{"id": "import-kubeconfig", "label": "Import kubeconfig", "accept": ".kubeconfig,.yaml,.yml"}},
		}},
		map[string]any{"text": map[string]any{"value": count}},
	}
	use = append(use, useLines(rows)...)
	if string(pdk.GetVar(varK9s)) == "1" {
		use = append(use,
			map[string]any{"text": map[string]any{"value": "k9s is in this vault's shell and reads the same clusters:", "tone": "muted"}},
			map[string]any{"copyLine": map[string]any{"value": "k9s", "label": "in the vault shell"}},
			map[string]any{"row": []any{
				map[string]any{"button": map[string]any{"id": "remove-k9s", "label": "Remove k9s"}},
			}},
		)
	} else {
		use = append(use, map[string]any{"row": []any{
			map[string]any{"button": map[string]any{"id": "add-k9s", "label": "Add k9s"}},
			map[string]any{"text": map[string]any{"value": "Optional: a terminal UI for your clusters, in the vault shell.", "tone": "muted"}},
		}})
	}
	list := []any{
		map[string]any{"row": []any{
			map[string]any{"button": map[string]any{"id": "remove-clusters", "label": "Remove selected", "needs": "clusters"}},
		}},
		map[string]any{"table": map[string]any{
			"id": "clusters",
			"columns": []any{
				map[string]any{"id": "cluster", "label": "Cluster"},
				map[string]any{"id": "where", "label": "Where"},
				map[string]any{"id": "version", "label": "Version"},
			},
			"rows":       tableRows,
			"select":     "many",
			"sortable":   true,
			"searchable": true,
			"empty":      "No clusters in this vault yet.",
		}},
	}
	stack := []any{
		map[string]any{"status": st},
		map[string]any{"tabs": map[string]any{
			"id":       "k8s",
			"selected": "use",
			"tabs": []any{
				map[string]any{"id": "use", "label": "Use", "children": use},
				map[string]any{"id": "clusters", "label": fmt.Sprintf("Clusters (%d)", len(rows)), "children": list},
			},
		}},
	}
	if errText := string(pdk.GetVar(varError)); errText != "" {
		stack = append([]any{map[string]any{"text": map[string]any{"value": errText, "tone": "error"}}}, stack...)
	}
	return map[string]any{"stack": stack}
}

func addView() map[string]any {
	doc := loadDiscover()
	vault := string(pdk.GetVar(varVault))
	from := string(pdk.GetVar(varFrom))
	stack := []any{
		map[string]any{"heading": map[string]any{"value": "Add clusters to " + vault, "level": 2}},
		map[string]any{"text": map[string]any{
			"value": "Clusters come from the plugins in " + vault + " that list them. Picked clusters go into this vault's kubeconfig, and their addresses are allowed with one approval.",
			"tone":  "muted",
		}},
	}
	// Source chips: All, then each plugin that lists clusters.
	if len(doc.Sources) > 0 || from != "" {
		chips := []any{}
		label := "All"
		if from == "" {
			label = "● All"
		}
		chips = append(chips, map[string]any{"button": map[string]any{"id": "from-all", "label": label}})
		for _, src := range doc.Sources {
			l := src.Title
			if src.SignedIn {
				l += fmt.Sprintf(" (%d)", src.Count)
			}
			if src.Plugin == from {
				l = "● " + l
			}
			chips = append(chips, map[string]any{"button": map[string]any{"id": "from-" + src.Plugin, "label": l}})
		}
		stack = append(stack, map[string]any{"row": chips})
	}
	for _, src := range doc.Sources {
		switch {
		case src.Error != "" && !src.SignedIn:
			stack = append(stack, map[string]any{"status": map[string]any{"level": "warning", "text": src.Title + ": " + src.Error}})
		case !src.SignedIn:
			stack = append(stack, map[string]any{"status": map[string]any{"level": "warning", "text": src.Title + " is not signed in. Sign in from its tab, then Refresh."}})
		case src.Error != "":
			stack = append(stack, map[string]any{"status": map[string]any{"level": "warning", "text": src.Title + ": some clusters could not be listed: " + src.Error}})
		case src.Note != "":
			stack = append(stack, map[string]any{"text": map[string]any{"value": "⚠ " + src.Title + ": " + src.Note, "tone": "muted"}})
		}
	}
	for _, n := range doc.Notes {
		stack = append(stack, map[string]any{"text": map[string]any{"value": n, "tone": "muted"}})
	}
	rows := []any{}
	inVault := 0
	for i, c := range doc.Clusters {
		if c.InVault {
			inVault++
			continue
		}
		// Row ids are short; a provider's own id can be long and use any
		// characters. pickedClusterIDs maps them back.
		rows = append(rows, map[string]any{"id": fmt.Sprintf("c%d", i), "cells": map[string]string{
			"cluster": c.Name,
			"where":   c.Where,
			"version": c.Version,
		}})
	}
	stack = append(stack, map[string]any{"table": map[string]any{
		"id": "add-table",
		"columns": []map[string]string{
			{"id": "cluster", "label": "Cluster"},
			{"id": "where", "label": "Where"},
			{"id": "version", "label": "Version"},
		},
		"rows":       rows,
		"empty":      "No new clusters to add.",
		"select":     "many",
		"searchable": true,
		"sortable":   true,
	}})
	if inVault > 0 {
		stack = append(stack, map[string]any{"text": map[string]any{
			"value": fmt.Sprintf("%d listed cluster%s already in %s.", inVault, plural(inVault), vault),
			"tone":  "muted",
		}})
	}
	stack = append(stack, map[string]any{"row": []any{
		map[string]any{"button": map[string]any{"id": "add-picked", "label": "Add selected", "needs": "add-table", "approval": true}},
		map[string]any{"button": map[string]any{"id": "refresh-discover", "label": "Refresh"}},
		map[string]any{"button": map[string]any{"id": "cancel-add", "label": "Cancel"}},
	}})
	if errText := string(pdk.GetVar(varError)); errText != "" {
		stack = append([]any{map[string]any{"text": map[string]any{"value": errText, "tone": "error"}}}, stack...)
	}
	return map[string]any{"stack": stack}
}

func busyView() map[string]any {
	label := string(pdk.GetVar(varProgress))
	if label == "" {
		label = "Working"
	}
	return map[string]any{"stack": []any{
		map[string]any{"status": map[string]any{"level": "warning", "text": label}},
		map[string]any{"progress": map[string]any{"value": 50, "label": label}},
	}}
}

func clusterRows() []clusterRow {
	var rows []clusterRow
	_ = json.Unmarshal(pdk.GetVar(varClusters), &rows)
	return rows
}

func loadDiscover() discoverDoc {
	var doc discoverDoc
	_ = json.Unmarshal(pdk.GetVar(varDiscover), &doc)
	return doc
}

func pickedIDs() []string {
	var ids []string
	_ = json.Unmarshal(pdk.GetVar(varPicked), &ids)
	if ids == nil {
		return []string{}
	}
	return ids
}

func setPicked(ids []string) error {
	if ids == nil {
		ids = []string{}
	}
	raw, _ := json.Marshal(ids)
	pdk.SetVar(varPicked, raw)
	return nil
}

func selectedRows() []string {
	var ids []string
	_ = json.Unmarshal(pdk.GetVar(varSelected), &ids)
	return ids
}

func valueStrings(v protocol.UIValue) []string {
	if list, ok := v.Strings(); ok {
		out := make([]string, 0, len(list))
		for _, s := range list {
			if s != "" && s != "none" {
				out = append(out, s)
			}
		}
		return out
	}
	if s, ok := v.Text(); ok && s != "" && s != "none" {
		return []string{s}
	}
	return nil
}

func daemonCall(method string, params any) (json.RawMessage, error) {
	id := nextID.Add(1)
	var callParams any
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		callParams = json.RawMessage(b)
	}
	call, err := protocol.NewRequest(protocol.NumberID(id), method, callParams)
	if err != nil {
		return nil, fmt.Errorf("%s request: %w", method, err)
	}
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodDaemon, protocol.DaemonParams{
		Daemon: "kubed",
		Call:   call,
	})
	if err != nil {
		return nil, err
	}
	reply, err := callHost(req)
	if err != nil {
		return nil, err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return nil, err
	}
	resp, err := msg.Response()
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("%s", resp.Error.Message)
	}
	return resp.Result, nil
}

func askHost(host, reason string) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodAskHost, protocol.AskHostParams{
		Host:   host,
		Reason: reason,
	})
	if err != nil {
		return err
	}
	reply, err := callHost(req)
	if err != nil {
		return err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return err
	}
	resp, err := msg.Response()
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return fmt.Errorf("%s", resp.Error.Message)
	}
	return nil
}

func exportFile(name string, body []byte) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodExport, protocol.ExportParams{
		Name:          name,
		ContentBase64: base64.StdEncoding.EncodeToString(body),
	})
	if err != nil {
		return err
	}
	reply, err := callHost(req)
	if err != nil {
		return err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return err
	}
	resp, err := msg.Response()
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return fmt.Errorf("%s", resp.Error.Message)
	}
	return nil
}

func audit(event string, fields map[string]string) error {
	note, err := protocol.NewNotification(protocol.MethodAudit, protocol.AuditParams{
		Event:  event,
		Fields: fields,
	})
	if err != nil {
		return err
	}
	_, err = callHost(note)
	return err
}

func callHost(msg any) (json.RawMessage, error) {
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	mem := pdk.AllocateBytes(b)
	out := cvHost(mem.Offset())
	if out == 0 {
		return nil, nil
	}
	found := pdk.FindMemory(out)
	return json.RawMessage(found.ReadBytes()), nil
}

func fail(err error) int32 {
	pdk.SetError(err)
	return 1
}

func mergeKubeconfigs(files map[string][]byte) []byte {
	vaults := make([]string, 0, len(files))
	for v := range files {
		vaults = append(vaults, v)
	}
	sort.Strings(vaults)
	var clusters, contexts, users []string
	current := ""
	for _, v := range vaults {
		c, ctx, u, cur := splitExportSections(string(files[v]))
		clusters = append(clusters, c...)
		contexts = append(contexts, ctx...)
		users = append(users, u...)
		if current == "" {
			current = cur
		}
	}
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: Config\nclusters:\n")
	for _, block := range clusters {
		b.WriteString(block)
	}
	b.WriteString("contexts:\n")
	for _, block := range contexts {
		b.WriteString(block)
	}
	b.WriteString("users:\n")
	for _, block := range users {
		b.WriteString(block)
	}
	if current != "" {
		b.WriteString("current-context: " + current + "\n")
	}
	return []byte(b.String())
}

func splitExportSections(raw string) (clusters, contexts, users []string, current string) {
	section := ""
	var buf []string
	flush := func() {
		if len(buf) == 0 {
			return
		}
		block := strings.Join(buf, "\n") + "\n"
		switch section {
		case "clusters":
			clusters = append(clusters, block)
		case "contexts":
			contexts = append(contexts, block)
		case "users":
			users = append(users, block)
		}
		buf = nil
	}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		switch trim {
		case "clusters:":
			flush()
			section = "clusters"
			continue
		case "contexts:":
			flush()
			section = "contexts"
			continue
		case "users:":
			flush()
			section = "users"
			continue
		}
		if strings.HasPrefix(trim, "current-context:") {
			flush()
			section = ""
			current = strings.TrimSpace(strings.TrimPrefix(trim, "current-context:"))
			continue
		}
		if section == "" || trim == "" || strings.HasPrefix(trim, "apiVersion:") || strings.HasPrefix(trim, "kind:") {
			continue
		}
		if strings.HasPrefix(trim, "- ") && len(buf) > 0 {
			flush()
		}
		buf = append(buf, line)
	}
	flush()
	return clusters, contexts, users, current
}

// useLines are the two things to copy: a kubectl command that works as
// is (this vault's kubeconfig and its first cluster's context), and the
// kubeconfig path itself.
func useLines(rows []clusterRow) []any {
	vault := string(pdk.GetVar(varVault))
	dir := string(pdk.GetVar(varExports))
	if dir == "" {
		dir = "~/.cv/exports/kubernetes"
	}
	path := dir + "/kube/" + vault + ".config"
	out := []any{}
	if len(rows) > 0 {
		names := make([]string, 0, len(rows))
		for _, r := range rows {
			names = append(names, r.Name)
		}
		sort.Strings(names)
		out = append(out, map[string]any{"copyLine": map[string]any{
			"label": "Try it",
			"value": "kubectl --kubeconfig " + shellQuote(path) + " --context " + shellQuote(vault+"/"+names[0]) + " get namespaces",
		}})
	}
	out = append(out, map[string]any{"copyLine": map[string]any{
		"label": "Kubeconfig",
		"value": path,
	}})
	on := string(pdk.GetVar(varSharedOff)) != "1"
	file := "kubectl's shared file"
	if len(pdk.GetVar(varMacOwn)) > 0 {
		file = "The shared file below, for a KUBECONFIG of your own,"
	}
	hint := file + " has " + vault + "'s clusters while " + vault + " is unlocked, and drops them when it locks. This vault's own file above always has them."
	if !on {
		hint = "Off: the shared file never lists " + vault + "'s clusters. Use this vault's own file above."
	}
	out = append(out,
		map[string]any{"switch": map[string]any{
			"id":    "shared-kube",
			"label": "List " + vault + " in the shared kubeconfig while unlocked",
			"value": on,
			"hint":  hint,
		}},
		map[string]any{"copyLine": map[string]any{"label": "Shared kubeconfig", "value": dir + "/kube/config"}},
	)
	return append(out, macLines()...)
}

// macLines is the "kubectl on this Mac" switch: the app makes kubectl's
// default kubeconfig a link to one with the open vaults that are on, and puts
// the person's own file back as it was when the last one goes off. Each vault
// has its own. An earlier app has one for the whole Mac, the same in every
// vault, and links to the shared kubeconfig.
func macLines() []any {
	state := string(pdk.GetVar(varMac))
	file := string(pdk.GetVar(varMacFile))
	if state == "" || file == "" {
		return nil
	}
	orig := string(pdk.GetVar(varMacOriginal))
	vault, own := string(pdk.GetVar(varVault)), len(pdk.GetVar(varMacOwn)) > 0
	label := "kubectl on this Mac uses the shared kubeconfig"
	hint := "Off: kubectl uses your own " + file + "."
	if own {
		label = "kubectl on this Mac uses " + vault + "'s clusters"
		hint = "Off: plain kubectl does not see " + vault + "'s clusters. On makes " + file + " a list of the clusters of the open vaults that are on, in place of your own file."
	}
	switch state {
	case "on":
		hint = "On: " + file + " is the shared kubeconfig, so plain kubectl sees the clusters of every unlocked vault. Your own file is kept as " + orig + " and comes back unchanged when you turn this off. A KUBECONFIG set in your shell still wins."
		if own {
			hint = "On: plain kubectl sees " + vault + "'s clusters while " + vault + " is open, beside those of other open vaults that are on. Your own " + file + " is kept as " + orig + " and comes back unchanged when this is off in every vault. A KUBECONFIG set in your shell still wins."
		}
	case "other":
		hint = file + " is in use by another Credential Vault on this computer (its data is in " + string(pdk.GetVar(varMacOwner)) + "). Turn this on to use this one instead. Your own file stays kept as " + orig + " and comes back when the switch goes off."
	case "conflict":
		hint = orig + " is still there from an earlier switch, and " + file + " has been replaced since. Put your file back by hand, then turn this on again."
	}
	return []any{map[string]any{"switch": map[string]any{
		"id":       "kube-on-mac",
		"label":    label,
		"value":    state == "on",
		"hint":     hint,
		"disabled": state == "conflict",
	}}}
}

// macHookup asks the app to read, turn on or turn off the link from
// ~/.kube/config. Only the app touches that file.
func macHookup(op string) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), "macHookup", map[string]string{"op": op})
	if err != nil {
		return err
	}
	reply, err := callHost(req)
	if err != nil {
		pdk.SetVar(varMac, nil)
		return err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return err
	}
	resp, err := msg.Response()
	if err != nil {
		return err
	}
	if resp.Error != nil {
		if op == "get" {
			pdk.SetVar(varMac, nil)
		}
		return fmt.Errorf("kubectl on this Mac: %s", resp.Error.Message)
	}
	var st struct {
		State    string `json:"state"`
		File     string `json:"file"`
		Original string `json:"original"`
		Owner    string `json:"owner"`
		PerVault bool   `json:"perVault"` // not from an app before 0.19
	}
	if err := json.Unmarshal(resp.Result, &st); err != nil {
		return err
	}
	pdk.SetVar(varMacOwn, nil)
	if st.PerVault {
		pdk.SetVar(varMacOwn, []byte("1"))
	}
	pdk.SetVar(varMac, []byte(st.State))
	pdk.SetVar(varMacFile, []byte(st.File))
	pdk.SetVar(varMacOriginal, []byte(st.Original))
	pdk.SetVar(varMacOwner, []byte(st.Owner))
	return nil
}

// shellQuote quotes s for a POSIX shell when it needs it.
func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-~:@", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// dropHosts removes rules for addresses this plugin asked for and no
// longer uses. It takes access away, so there is no prompt.
func dropHosts(hosts []string) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), "dropHosts", map[string]any{"hosts": hosts})
	if err != nil {
		return err
	}
	reply, err := callHost(req)
	if err != nil {
		return err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return err
	}
	resp, err := msg.Response()
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return fmt.Errorf("%s", resp.Error.Message)
	}
	return nil
}

// askHosts asks the vault to allow hosts. via names, per host, the
// plugin whose integration listed the cluster. allowed holds the hosts
// the person was asked about and approved (keys as askKey gives them): a
// host the vault already allowed is not asked about and is not in it. On
// an error it holds the hosts that parts approved before a refusal (only
// when the vault asked in parts); they stay allowed.
func askHosts(hosts []string, reason string, via map[string]string) (allowed map[string]bool, err error) {
	id := nextID.Add(1)
	params := map[string]any{"hosts": hosts, "reason": reason}
	if len(via) > 0 {
		params["via"] = via
	}
	req, err := protocol.NewRequest(protocol.NumberID(id), "askHosts", params)
	if err != nil {
		return nil, err
	}
	reply, err := callHost(req)
	if err != nil {
		return nil, err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return nil, err
	}
	resp, err := msg.Response()
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		allowed = map[string]bool{}
		var data struct {
			Added []string `json:"added"`
		}
		if len(resp.Error.Data) > 0 && json.Unmarshal(resp.Error.Data, &data) == nil {
			for _, h := range data.Added {
				allowed[askKey(h)] = true
			}
		}
		return allowed, fmt.Errorf("%s", resp.Error.Message)
	}
	allowed = map[string]bool{}
	var result struct {
		Added []string `json:"added"`
	}
	if len(resp.Result) > 0 && json.Unmarshal(resp.Result, &result) == nil {
		for _, h := range result.Added {
			allowed[askKey(h)] = true
		}
	}
	return allowed, nil
}

// askKey is the form the vault reports an asked host in: lower case,
// with :443 when no port is given.
func askKey(host string) string {
	host = strings.ToLower(host)
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	return host
}

// pickedClusterIDs turns the picked table rows (c<index>) into cluster ids.
func pickedClusterIDs() []string {
	doc := loadDiscover()
	var ids []string
	for _, row := range pickedIDs() {
		var i int
		if _, err := fmt.Sscanf(row, "c%d", &i); err != nil || i < 0 || i >= len(doc.Clusters) {
			continue
		}
		ids = append(ids, doc.Clusters[i].ID)
	}
	return ids
}

// addTool asks the app to add one of this plugin's optional tools.
func addTool(name string) error { return toolCall(protocol.MethodAddTool, name) }

// toolCall sends addTool or removeTool for one optional tool.
func toolCall(method, name string) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), method, map[string]string{"tool": name})
	if err != nil {
		return err
	}
	reply, err := callHost(req)
	if err != nil {
		return err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return err
	}
	resp, err := msg.Response()
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return fmt.Errorf("%s %s: %s", method, name, resp.Error.Message)
	}
	return nil
}
