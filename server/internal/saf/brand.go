// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	_ "embed"
	"encoding/json"
	"log"
	"os"
)

// Brand centralises every white-label element. Override it at runtime with
// --brand /path/brand.json (same keys) to resell under another name.
type Brand struct {
	Name        string `json:"name"`         // SENTINEL-AGENTIC-FIM
	Short       string `json:"short"`        // SENTINEL
	Tagline     string `json:"tagline"`      // displayed on login
	Vendor      string `json:"vendor"`       // legal entity
	SupportURL  string `json:"support_url"`  // help link
	SupportMail string `json:"support_mail"` // support e-mail
	AgentName   string `json:"agent_name"`   // service name on endpoints
	Primary     string `json:"primary"`      // accent colour
	Secondary   string `json:"secondary"`    // second accent
	Danger      string `json:"danger"`
	LogoSVG     string `json:"logo_svg"` // inline SVG markup (optional)
	DefaultOrg  string `json:"default_org"`
	Version     string `json:"version"`
}

//go:embed brand.default.json
var defaultBrandJSON []byte

var Version = "1.5.0"

func LoadBrand(path string) Brand {
	var b Brand
	json.Unmarshal(defaultBrandJSON, &b)
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			log.Printf("brand: %v (charte par défaut conservée)", err)
		} else if err := json.Unmarshal(raw, &b); err != nil {
			log.Printf("brand: %v (charte par défaut conservée)", err)
		}
	}
	b.Version = Version
	return b
}
