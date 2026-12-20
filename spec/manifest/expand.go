package manifest

import (
	"errors"
	"fmt"
	"strings"
)

// ExpandExports fills export names for one vault.
// vault is the vault name (letters, digits, and dashes). plugin must be m.ID.
// vars maps each declared variable to its values. A list variable contributes
// one name per value. Several list variables in one name expand as a cartesian
// product, and the same variable used twice takes a single value. Values are
// checked against the variable's type. A value used in an export must be one
// path segment.
func (m *Manifest) ExpandExports(vault, plugin string, vars map[string][]string) ([]string, error) {
	if m == nil {
		return nil, errors.New("manifest: nil manifest")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if err := validateVaultName(vault); err != nil {
		return nil, err
	}
	if plugin != m.ID {
		return nil, fmt.Errorf("manifest: plugin %q does not match id %q", plugin, m.ID)
	}
	used := map[string]bool{}
	for _, name := range m.Exports {
		holders, err := scanPlaceholders(name)
		if err != nil {
			return nil, fmt.Errorf("manifest: export %q: %w", name, err)
		}
		for _, holder := range holders {
			if holder != "vault" && holder != "plugin" {
				used[holder] = true
			}
		}
	}
	bound, err := m.bindVars(vars, used)
	if err != nil {
		return nil, err
	}
	return m.expandList(m.Exports, vault, plugin, bound, false)
}

// ExpandStaticRules fills networkRules.static.
// A list variable expands to one host:port per value. Values are checked
// against the variable's type, and each result must be a host and a port.
// {{plugin}} is filled from the manifest id. {{vault}} cannot be filled here,
// because this call has no vault name, and is refused.
func (m *Manifest) ExpandStaticRules(vars map[string][]string) ([]string, error) {
	if m == nil {
		return nil, errors.New("manifest: nil manifest")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if m.NetworkRules == nil || len(m.NetworkRules.Static) == 0 {
		if err := m.checkUnusedVars(vars); err != nil {
			return nil, err
		}
		return nil, nil
	}
	for _, rule := range m.NetworkRules.Static {
		holders, err := scanPlaceholders(rule)
		if err != nil {
			return nil, fmt.Errorf("manifest: network rule %q: %w", rule, err)
		}
		for _, holder := range holders {
			if holder == "vault" {
				return nil, fmt.Errorf("manifest: network rule %q uses {{vault}}, which ExpandStaticRules cannot fill", rule)
			}
		}
	}
	bound, err := m.bindVars(vars, nil)
	if err != nil {
		return nil, err
	}
	return m.expandList(m.NetworkRules.Static, "", m.ID, bound, true)
}

func (m *Manifest) checkUnusedVars(vars map[string][]string) error {
	_, err := m.bindVars(vars, nil)
	return err
}

func (m *Manifest) bindVars(vars map[string][]string, exportUse map[string]bool) (map[string][]string, error) {
	if vars == nil {
		vars = map[string][]string{}
	}
	for name := range vars {
		if name == "vault" || name == "plugin" {
			return nil, fmt.Errorf("manifest: variable %q is built in and is not set in vars", name)
		}
		if _, ok := m.Variables[name]; !ok {
			return nil, fmt.Errorf("manifest: variable %q is not declared", name)
		}
	}
	bound := make(map[string][]string, len(vars))
	for name, spec := range m.Variables {
		vals, ok := vars[name]
		if !ok {
			continue
		}
		if spec.List {
			seen := make(map[string]struct{}, len(vals))
			for _, val := range vals {
				if _, dup := seen[val]; dup {
					return nil, fmt.Errorf("manifest: variable %q: duplicate value %q", name, val)
				}
				seen[val] = struct{}{}
				if err := spec.checkValue(val, true); err != nil {
					return nil, fmt.Errorf("manifest: variable %q: %w", name, err)
				}
				if exportUse[name] {
					if err := pathSegment(val); err != nil {
						return nil, fmt.Errorf("manifest: variable %q: value %q: %w", name, val, err)
					}
				}
			}
		} else if len(vals) != 1 {
			return nil, fmt.Errorf("manifest: variable %q: want exactly one value, got %d", name, len(vals))
		} else {
			if err := spec.checkValue(vals[0], true); err != nil {
				return nil, fmt.Errorf("manifest: variable %q: %w", name, err)
			}
			if exportUse[name] {
				if err := pathSegment(vals[0]); err != nil {
					return nil, fmt.Errorf("manifest: variable %q: value %q: %w", name, vals[0], err)
				}
			}
		}
		copied := make([]string, len(vals))
		copy(copied, vals)
		bound[name] = copied
	}
	return bound, nil
}

func (m *Manifest) expandList(templates []string, vault, plugin string, bound map[string][]string, rules bool) ([]string, error) {
	var out []string
	seen := map[string]struct{}{}
	for _, tmpl := range templates {
		rows, err := m.expandOne(tmpl, vault, plugin, bound, rules)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if _, dup := seen[row]; dup {
				kind := "export"
				if rules {
					kind = "network rule"
				}
				return nil, fmt.Errorf("manifest: duplicate expanded %s %q", kind, row)
			}
			seen[row] = struct{}{}
			out = append(out, row)
		}
	}
	return out, nil
}

func (m *Manifest) expandOne(tmpl, vault, plugin string, bound map[string][]string, rules bool) ([]string, error) {
	names, err := scanPlaceholders(tmpl)
	if err != nil {
		return nil, err
	}
	base := map[string]string{}
	var dims []dim
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		switch name {
		case "vault":
			if rules {
				return nil, fmt.Errorf("manifest: %q uses {{vault}}, which ExpandStaticRules cannot fill", tmpl)
			}
			base[name] = vault
		case "plugin":
			base[name] = plugin
		default:
			vals, ok := bound[name]
			if !ok {
				return nil, fmt.Errorf("manifest: variable %q has no value", name)
			}
			spec := m.Variables[name]
			if spec.List {
				dims = append(dims, dim{name: name, vals: vals})
			} else {
				base[name] = vals[0]
			}
		}
	}
	combos := combinations(dims)
	if len(dims) > 0 && len(combos) == 0 {
		return nil, nil
	}
	rows := make([]string, 0, len(combos))
	for _, combo := range combos {
		filled, err := substitute(tmpl, mergeVals(base, combo))
		if err != nil {
			return nil, fmt.Errorf("manifest: %w", err)
		}
		if rules {
			if err := validateRule(filled); err != nil {
				return nil, fmt.Errorf("manifest: network rule %q: %w", filled, err)
			}
		} else if err := validateExportPath(filled); err != nil {
			return nil, fmt.Errorf("manifest: export %q: %w", filled, err)
		}
		rows = append(rows, filled)
	}
	return rows, nil
}

func validateRule(rule string) error {
	if strings.Contains(rule, "{{") || strings.Contains(rule, "}}") {
		return fmt.Errorf("%q still contains a placeholder", rule)
	}
	host, port, err := splitHostPort(rule)
	if err != nil {
		return err
	}
	if err := validateHost(host); err != nil {
		return err
	}
	if err := validatePort(port); err != nil {
		return err
	}
	return nil
}

func validateExportPath(name string) error {
	if err := validateExportTemplate(name); err != nil {
		return err
	}
	if strings.Contains(name, "{{") || strings.Contains(name, "}}") {
		return fmt.Errorf("path %q still contains a placeholder", name)
	}
	return nil
}

type dim struct {
	name string
	vals []string
}

func combinations(dims []dim) []map[string]string {
	out := []map[string]string{{}}
	for _, d := range dims {
		if len(d.vals) == 0 {
			return nil
		}
		next := make([]map[string]string, 0, len(out)*len(d.vals))
		for _, base := range out {
			for _, val := range d.vals {
				row := make(map[string]string, len(base)+1)
				for k, v := range base {
					row[k] = v
				}
				row[d.name] = val
				next = append(next, row)
			}
		}
		out = next
	}
	return out
}

func mergeVals(base, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func substitute(tmpl string, vals map[string]string) (string, error) {
	var b strings.Builder
	b.Grow(len(tmpl))
	for i := 0; i < len(tmpl); {
		if tmpl[i] == '{' && i+1 < len(tmpl) && tmpl[i+1] == '{' {
			loc := placeholderRE.FindStringSubmatchIndex(tmpl[i:])
			if loc == nil || loc[0] != 0 {
				return "", fmt.Errorf("invalid placeholder in %q", tmpl)
			}
			name := tmpl[i:][loc[2]:loc[3]]
			val, ok := vals[name]
			if !ok {
				return "", fmt.Errorf("placeholder {{%s}} has no value", name)
			}
			b.WriteString(val)
			i += loc[1]
			continue
		}
		b.WriteByte(tmpl[i])
		i++
	}
	return b.String(), nil
}
