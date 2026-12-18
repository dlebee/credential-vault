package main

// The resolver (lab e16): works out the dependency closure of each runtime
// from Azure Linux 3's repodata (primary.xml), on the Mac, with no
// rpm/tdnf/Docker. A runtime is a set of root packages plus the runtimes it
// builds on. Its lock is the closure of its roots minus what its dependency
// runtimes already contain, minus an explicit "ignore" list (scriptlet-only
// or optional deps cut on purpose). Every package is pinned by name, EVR,
// URL, size and the repo's SHA-256.

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode"
)


type entry struct {
	Name  string `xml:"name,attr"`
	Flags string `xml:"flags,attr"`
	Epoch string `xml:"epoch,attr"`
	Ver   string `xml:"ver,attr"`
	Rel   string `xml:"rel,attr"`
	Pre   string `xml:"pre,attr"`
}

type pkg struct {
	Name    string `xml:"name"`
	Arch    string `xml:"arch"`
	Version struct {
		Epoch string `xml:"epoch,attr"`
		Ver   string `xml:"ver,attr"`
		Rel   string `xml:"rel,attr"`
	} `xml:"version"`
	Checksum string `xml:"checksum"`
	Size     struct {
		Package   int64 `xml:"package,attr"`
		Installed int64 `xml:"installed,attr"`
	} `xml:"size"`
	Location struct {
		Href string `xml:"href,attr"`
	} `xml:"location"`
	Format struct {
		Provides []entry  `xml:"provides>entry"`
		Requires []entry  `xml:"requires>entry"`
		Files    []string `xml:"file"`
	} `xml:"format"`
	base string
}

func (p *pkg) evr() string { return p.Version.Ver + "-" + p.Version.Rel }

// rpmvercmp, the usual algorithm (enough for picking the newest build).
func vercmp(a, b string) int {
	for a != "" || b != "" {
		a = strings.TrimLeftFunc(a, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '~' })
		b = strings.TrimLeftFunc(b, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '~' })
		if a == "" || b == "" {
			break
		}
		num := unicode.IsDigit(rune(a[0]))
		take := func(s string) (string, string) {
			i := 0
			for i < len(s) && (unicode.IsDigit(rune(s[i])) == num) && (unicode.IsDigit(rune(s[i])) || unicode.IsLetter(rune(s[i]))) {
				i++
			}
			return s[:i], s[i:]
		}
		var x, y string
		x, a = take(a)
		y, b = take(b)
		if y == "" {
			if num {
				return 1
			}
			return -1
		}
		if num {
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				if len(x) > len(y) {
					return 1
				}
				return -1
			}
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return -1
	}
	return 1
}

func newer(p, q *pkg) bool {
	if c := vercmp(p.Version.Epoch, q.Version.Epoch); c != 0 {
		return c > 0
	}
	if c := vercmp(p.Version.Ver, q.Version.Ver); c != 0 {
		return c > 0
	}
	return vercmp(p.Version.Rel, q.Version.Rel) > 0
}

type def struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Roots   []string `json:"roots"`
	Deps    []string `json:"deps"`
	Ignore  []string `json:"ignore"` // package names or capabilities not followed; "*" = data only
	Note    string   `json:"note,omitempty"`
	Post    []string `json:"post,omitempty"`
}

type lockPkg struct {
	Name      string `json:"name"`
	EVR       string `json:"evr"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Installed int64  `json:"installed"`
	Why       string `json:"why"`
}

type lockRT struct {
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Deps      []string  `json:"deps"`
	Packages  []lockPkg `json:"packages"`
	Download  int64     `json:"download"`
	Installed int64     `json:"installed"`
	Note      string    `json:"note,omitempty"`
	Post      []string  `json:"post,omitempty"`
}

var (
	byName   = map[string]*pkg{}
	allVers  = map[string]*pkg{} // "name=ver-rel"
	provides = map[string][]*pkg{}
)

// resolve computes each runtime's closure and writes the lock (the
// runtimes.json the engine embeds). It fails on an unresolved requirement
// or a package that would land in two runtimes.
func resolve(defsPath, outPath string, repos []string) error {
	for _, a := range repos {
		file, base, _ := strings.Cut(a, "=")
		load(file, base)
	}
	for _, p := range byName {
		provides[p.Name] = append(provides[p.Name], p)
		for _, e := range p.Format.Provides {
			provides[e.Name] = append(provides[e.Name], p)
		}
		for _, f := range p.Format.Files {
			provides[f] = append(provides[f], p)
		}
	}
	var defs []def
	b, err := os.ReadFile(defsPath)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &defs); err != nil {
		return err
	}
	var problems []string
	sets := map[string]map[string]bool{} // runtime -> all packages incl. deps
	var out []lockRT
	owner := map[string][]string{}
	for _, d := range defs {
		have := map[string]bool{}
		for _, dep := range d.Deps {
			for n := range sets[dep] {
				have[n] = true
			}
		}
		ign := map[string]bool{}
		for _, i := range d.Ignore {
			ign[i] = true
		}
		ignored := func(n string) bool {
			if ign[n] {
				return true
			}
			for _, i := range d.Ignore {
				if strings.HasSuffix(i, "*") && i != "*" && strings.HasPrefix(n, strings.TrimSuffix(i, "*")) {
					return true
				}
			}
			return false
		}
		cut := map[string]string{}
		why := map[string]string{}
		chosen := map[string]*pkg{}
		get := func(n string) *pkg {
			if p := chosen[n]; p != nil {
				return p
			}
			return byName[n]
		}
		var queue []string
		for _, r := range d.Roots {
			if strings.Contains(r, "=") {
				p := allVers[r]
				if p == nil {
					return fmt.Errorf("no package %s", r)
				}
				r = p.Name
				chosen[r] = p
			}
			if byName[r] == nil {
				return fmt.Errorf("no package %s", r)
			}
			if !have[r] {
				why[r] = "root"
				queue = append(queue, r)
			}
		}
		var unresolved []string
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			if ign["*"] {
				continue
			}
			for _, rq := range get(n).Format.Requires {
				if rq.Pre == "1" || strings.HasPrefix(rq.Name, "rpmlib(") || strings.HasPrefix(rq.Name, "(") || ign[rq.Name] {
					continue
				}
				p := pick(rq.Name, have, why)
				if p == nil {
					unresolved = append(unresolved, n+" -> "+rq.Name)
					continue
				}
				if ignored(p.Name) {
					if cut[p.Name] == "" {
						cut[p.Name] = n
					}
					continue
				}
				if have[p.Name] || why[p.Name] != "" {
					continue
				}
				why[p.Name] = n + " (" + rq.Name + ")"
				queue = append(queue, p.Name)
			}
		}
		all := map[string]bool{}
		for n := range have {
			all[n] = true
		}
		rt := lockRT{Name: d.Name, Version: d.Version, Deps: d.Deps, Note: d.Note, Post: d.Post}
		var names []string
		for n := range why {
			names = append(names, n)
			all[n] = true
		}
		sort.Strings(names)
		for _, n := range names {
			p := get(n)
			rt.Packages = append(rt.Packages, lockPkg{Name: n, EVR: p.evr(), URL: p.base + "/" + p.Location.Href, SHA256: p.Checksum,
				Size: p.Size.Package, Installed: p.Size.Installed, Why: why[n]})
			rt.Download += p.Size.Package
			rt.Installed += p.Size.Installed
		}
		sets[d.Name] = all
		out = append(out, rt)
		fmt.Printf("== %s %s (deps %v): %d packages, download %.1f MB, installed %.1f MB\n", d.Name, d.Version, d.Deps, len(names),
			float64(rt.Download)/1e6, float64(rt.Installed)/1e6)
		for _, p := range rt.Packages {
			fmt.Printf("   %-28s %-22s %7.2f MB  <- %s\n", p.Name, p.EVR, float64(p.Installed)/1e6, p.Why)
		}
		var cuts []string
		for n, by := range cut {
			cuts = append(cuts, n+"<-"+by)
		}
		sort.Strings(cuts)
		if len(cuts) > 0 {
			fmt.Printf("   cut on purpose: %s\n", strings.Join(cuts, ", "))
		}
		for _, p := range rt.Packages {
			owner[p.Name] = append(owner[p.Name], d.Name)
		}
		for _, u := range unresolved {
			fmt.Printf("   UNRESOLVED %s\n", u)
			problems = append(problems, "unresolved "+u)
		}
	}
	for n, o := range owner {
		if len(o) > 1 {
			fmt.Printf("OVERLAP: %s is in %v\n", n, o)
			problems = append(problems, fmt.Sprintf("%s is in %v", n, o))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("not written: %s", strings.Join(problems, "; "))
	}
	j, _ := json.MarshalIndent(out, "", " ")
	return os.WriteFile(outPath, append(j, '\n'), 0o644)
}

// pick chooses the package that provides cap: one already chosen or in a
// dependency runtime first, then the one named like the capability, then
// the shortest name (the "main" package rather than a -devel or -compat).
func pick(cap string, have map[string]bool, why map[string]string) *pkg {
	ps := provides[cap]
	if len(ps) == 0 {
		return nil
	}
	for _, p := range ps {
		if have[p.Name] || why[p.Name] != "" {
			return p
		}
	}
	best := ps[0]
	for _, p := range ps[1:] {
		if p.Name == cap && best.Name != cap || (best.Name != cap && len(p.Name) < len(best.Name)) {
			best = p
		}
	}
	return best
}

func load(file, base string) {
	f, err := os.Open(file)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	dec := xml.NewDecoder(f)
	for {
		t, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := t.(xml.StartElement)
		if !ok || se.Name.Local != "package" {
			continue
		}
		p := &pkg{}
		if err := dec.DecodeElement(p, &se); err != nil {
			fmt.Fprintln(os.Stderr, "repodata:", err)
			os.Exit(1)
		}
		if p.Arch != "aarch64" && p.Arch != "noarch" {
			continue
		}
		p.base = base
		allVers[p.Name+"="+p.evr()] = p
		if q := byName[p.Name]; q == nil || newer(p, q) {
			byName[p.Name] = p
		}
	}
}
