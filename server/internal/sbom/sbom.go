// Copyright (c) Optimium Nexus LLC. All rights reserved.

// Package sbom writes the software bill of materials of SENTINEL-AGENTIC-FIM
// binaries in CycloneDX 1.5 JSON (Reg. (EU) 2024/2847, Annex I Part II (1)).
// It reads the build information that the Go linker embeds in every binary
// (kept by -trimpath -ldflags "-s -w"): main module, toolchain, every
// dependency module with its checksum. No external tool, no network.
package sbom

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"time"
)

// Binary is one shipped executable and its embedded build information.
type Binary struct {
	Name   string
	SHA256 string // empty for the running binary
	Info   *debug.BuildInfo
}

// ReadBinary loads the build information and the SHA-256 of a Go executable.
func ReadBinary(path string) (Binary, error) {
	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		return Binary{}, fmt.Errorf("%s : informations de construction illisibles (%w)", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return Binary{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return Binary{}, err
	}
	return Binary{Name: filepath.Base(path), SHA256: hex.EncodeToString(h.Sum(nil)), Info: bi}, nil
}

// Self describes the running binary.
func Self(name string) (Binary, bool) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return Binary{}, false
	}
	return Binary{Name: name, Info: bi}, true
}

// Product identifies the delivered product (metadata.component).
type Product struct {
	Name, Version, Supplier, URL string
}

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Supplier   *entity    `json:"supplier,omitempty"`
	Hashes     []hash     `json:"hashes,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type entity struct {
	Name string   `json:"name"`
	URL  []string `json:"url,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// Document is a CycloneDX 1.5 bill of materials.
type Document struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

type metadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     []entity  `json:"tools,omitempty"`
	Component component `json:"component"`
	Supplier  *entity   `json:"supplier,omitempty"`
}

func goVersion(v string) string { return strings.TrimPrefix(strings.Fields(v + " ")[0], "go") }

// Build assembles the bill of materials of a product made of the given binaries.
// The timestamp comes from SOURCE_DATE_EPOCH when set (reproducible output).
func Build(p Product, bins []Binary) Document {
	sup := &entity{Name: p.Supplier}
	if p.URL != "" {
		sup.URL = []string{p.URL}
	}
	ts := time.Now().UTC()
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
		var sec int64
		if _, err := fmt.Sscan(s, &sec); err == nil {
			ts = time.Unix(sec, 0).UTC()
		}
	}
	root := component{Type: "application", BOMRef: "product", Name: p.Name, Version: p.Version, Supplier: sup}
	doc := Document{BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1,
		Metadata: metadata{Timestamp: ts.Format(time.RFC3339), Component: root, Supplier: sup,
			Tools: []entity{{Name: "sentinel-fim-sbom"}}}}

	libs := map[string]component{} // bom-ref -> library, shared by the binaries
	rootDeps := dependency{Ref: "product"}
	var binDeps []dependency
	sort.Slice(bins, func(i, j int) bool { return bins[i].Name < bins[j].Name })
	seen := map[string]bool{}
	for _, b := range bins {
		ref := "bin:" + b.Name
		if b.Info != nil { // the same program for several platforms
			var goos, goarch string
			for _, s := range b.Info.Settings {
				switch s.Key {
				case "GOOS":
					goos = s.Value
				case "GOARCH":
					goarch = s.Value
				}
			}
			if goos != "" {
				ref += ":" + goos + "/" + goarch
			}
		}
		if seen[ref] {
			continue
		}
		seen[ref] = true
		c := component{Type: "application", BOMRef: ref, Name: b.Name, Version: p.Version, Supplier: sup}
		if b.SHA256 != "" {
			c.Hashes = []hash{{Alg: "SHA-256", Content: b.SHA256}}
		}
		dep := dependency{Ref: ref, DependsOn: []string{}}
		if b.Info != nil {
			c.Properties = append(c.Properties, property{"go:module", b.Info.Main.Path}, property{"go:package", b.Info.Path})
			for _, s := range b.Info.Settings {
				switch s.Key {
				case "GOOS", "GOARCH", "CGO_ENABLED", "-trimpath", "vcs.revision", "vcs.time", "vcs.modified":
					c.Properties = append(c.Properties, property{"go:build:" + s.Key, s.Value})
				}
			}
			// the Go standard library is the only third-party code of the product
			gv := goVersion(b.Info.GoVersion)
			std := "pkg:golang/stdlib@v" + gv
			if _, ok := libs[std]; !ok {
				libs[std] = component{Type: "library", BOMRef: std, Name: "stdlib", Version: "v" + gv, PURL: std,
					Supplier: &entity{Name: "The Go Authors", URL: []string{"https://go.dev"}}}
			}
			dep.DependsOn = append(dep.DependsOn, std)
			for _, m := range b.Info.Deps {
				if m.Replace != nil {
					m = m.Replace
				}
				purl := "pkg:golang/" + m.Path + "@" + m.Version
				if _, ok := libs[purl]; !ok {
					lc := component{Type: "library", BOMRef: purl, Name: m.Path, Version: m.Version, PURL: purl}
					if m.Sum != "" {
						lc.Properties = []property{{"go:sum", m.Sum}}
					}
					libs[purl] = lc
				}
				dep.DependsOn = append(dep.DependsOn, purl)
			}
		}
		sort.Strings(dep.DependsOn)
		doc.Components = append(doc.Components, c)
		binDeps = append(binDeps, dep)
		rootDeps.DependsOn = append(rootDeps.DependsOn, ref)
	}
	keys := make([]string, 0, len(libs))
	for k := range libs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		doc.Components = append(doc.Components, libs[k])
		doc.Dependencies = append(doc.Dependencies, dependency{Ref: k, DependsOn: []string{}})
	}
	doc.Dependencies = append([]dependency{rootDeps}, append(binDeps, doc.Dependencies...)...)
	if doc.Components == nil {
		doc.Components = []component{}
	}

	// serial number derived from the content: same inputs, same document
	raw, _ := json.Marshal(doc.Components)
	sum := sha256.Sum256(append([]byte(p.Name+"\x00"+p.Version+"\x00"), raw...))
	s := hex.EncodeToString(sum[:16])
	doc.SerialNumber = fmt.Sprintf("urn:uuid:%s-%s-5%s-a%s-%s", s[0:8], s[8:12], s[13:16], s[17:20], s[20:32])
	return doc
}
