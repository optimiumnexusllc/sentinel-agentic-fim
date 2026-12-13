// Copyright (c) Optimium Nexus LLC. All rights reserved.

// sentinel-fim-sbom writes the CycloneDX 1.5 bill of materials of the
// delivered binaries (used by the release workflow):
//
//	go run ./tools/sbom -version 1.9.0 -o ../dist/sbom.cdx.json ../bin/* ../build/agents/sentinel-fim-agent-bin-*
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/sbom"
)

func main() {
	out := flag.String("o", "-", "fichier de sortie (- : sortie standard)")
	name := flag.String("name", "SENTINEL-AGENTIC-FIM", "nom du produit")
	version := flag.String("version", "", "version du produit")
	supplier := flag.String("supplier", "Optimium Nexus LLC", "fabricant")
	url := flag.String("url", "https://github.com/optimiumnexusllc/sentinel-agentic-fim", "site du fabricant")
	skipUnreadable := flag.Bool("skip-unreadable", false, "accepter des binaires sans informations de construction (listés sur la sortie d'erreur)")
	flag.Parse()
	if e := os.Getenv("SOURCE_DATE_EPOCH"); e != "" {
		var sec int64
		if _, err := fmt.Sscan(e, &sec); err != nil || sec <= 0 {
			fmt.Fprintln(os.Stderr, "SOURCE_DATE_EPOCH invalide :", e)
			os.Exit(2)
		}
	}
	if *version == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage : sentinel-fim-sbom -version X.Y.Z [-o fichier] binaire...")
		os.Exit(2)
	}
	var bins []sbom.Binary
	var unreadable []string
	for _, p := range flag.Args() {
		b, err := sbom.ReadBinary(p)
		if err != nil {
			unreadable = append(unreadable, err.Error())
			continue
		}
		bins = append(bins, b)
	}
	// a partial bill of materials must never ship silently: every input is
	// either described or named here, and only -skip-unreadable accepts a gap
	for _, u := range unreadable {
		fmt.Fprintln(os.Stderr, "non décrit :", u)
	}
	if len(unreadable) > 0 && !*skipUnreadable {
		fmt.Fprintf(os.Stderr, "%d binaire(s) illisible(s) : SBOM non écrite (-skip-unreadable pour l'accepter)\n", len(unreadable))
		os.Exit(1)
	}
	if len(bins) == 0 {
		fmt.Fprintln(os.Stderr, "aucun binaire Go lisible")
		os.Exit(1)
	}
	doc := sbom.Build(sbom.Product{Name: *name, Version: *version, Supplier: *supplier, URL: *url}, bins)
	raw, _ := json.MarshalIndent(doc, "", "  ")
	raw = append(raw, '\n')
	if *out == "-" {
		os.Stdout.Write(raw)
		return
	}
	if err := os.WriteFile(*out, raw, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "%s : %d binaires, %d composants\n", *out, len(bins), len(doc.Components))
}
