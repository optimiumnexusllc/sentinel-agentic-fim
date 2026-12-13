// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	_ "embed"
	"encoding/json"
	"log"
	"os"
)

// Brand centralises every white-label element: identity, logos, colours,
// typography, login page, console, communications, reports and the look of
// the appliance's operating system. The base brand is brand.default.json,
// overridden by the reseller's file (--brand); the white-label module
// (whitelabel.go) then manages editable profiles on top of it.
type Brand struct {
	// identity
	Name         string `json:"name"`    // SENTINEL-AGENTIC-FIM
	Short        string `json:"short"`   // SENTINEL
	Suffix       string `json:"suffix"`  // AGENTIC · FIM (under the short name)
	Tagline      string `json:"tagline"` // displayed on login
	Vendor       string `json:"vendor"`  // publisher shown to users
	LegalName    string `json:"legal_name,omitempty"`
	Address      string `json:"address,omitempty"`
	Website      string `json:"website,omitempty"`
	SupportURL   string `json:"support_url"`
	SupportMail  string `json:"support_mail"`
	SupportPhone string `json:"support_phone,omitempty"`
	Copyright    string `json:"copyright,omitempty"`
	PrivacyURL   string `json:"privacy_url,omitempty"`
	TermsURL     string `json:"terms_url,omitempty"`
	HelpURL      string `json:"help_url,omitempty"`
	DefaultOrg   string `json:"default_org"`
	AgentName    string `json:"agent_name"` // service name on endpoints

	// colours and typography
	Primary    string `json:"primary"`
	Secondary  string `json:"secondary"`
	Danger     string `json:"danger"`
	Success    string `json:"success,omitempty"`
	Warning    string `json:"warning,omitempty"`
	Info       string `json:"info,omitempty"`
	Theme      string `json:"theme,omitempty"`      // dark | light | auto
	Background string `json:"background,omitempty"` // page background override
	Surface    string `json:"surface,omitempty"`    // panels override
	Radius     int    `json:"radius,omitempty"`     // corner radius in px (default 14)
	Font       string `json:"font,omitempty"`       // system | humanist | geometric | serif | mono | custom
	Density    string `json:"density,omitempty"`    // comfortable | compact
	Backdrop   string `json:"backdrop,omitempty"`   // animated | grid | gradient | plain
	NoMotion   bool   `json:"no_motion,omitempty"`  // no animation at all

	// logos and images: asset kind → stored file (see brandAssetKinds)
	Assets  map[string]string `json:"assets,omitempty"`
	LogoSVG string            `json:"logo_svg"` // inline SVG (legacy, sanitised)

	// login page
	LoginTitle     string `json:"login_title,omitempty"`
	LoginSubtitle  string `json:"login_subtitle,omitempty"`
	LoginButton    string `json:"login_button,omitempty"`
	LoginNotice    string `json:"login_notice,omitempty"`     // legal notice under the form
	LoginNoticeAck bool   `json:"login_notice_ack,omitempty"` // the notice must be accepted
	LoginLayout    string `json:"login_layout,omitempty"`     // centered | split
	HideVersion    bool   `json:"hide_version,omitempty"`
	HideVendor     bool   `json:"hide_vendor,omitempty"`

	// console
	WindowTitle         string            `json:"window_title,omitempty"` // {page} · {name}
	Footer              string            `json:"footer,omitempty"`
	Classification      string            `json:"classification,omitempty"` // e.g. C2 — Diffusion restreinte
	ClassificationColor string            `json:"classification_color,omitempty"`
	Banner              string            `json:"banner,omitempty"`
	BannerLevel         string            `json:"banner_level,omitempty"` // info | warn | crit
	NavLabels           map[string]string `json:"nav_labels,omitempty"`
	CustomCSS           string            `json:"custom_css,omitempty"`

	// communications and reports
	NotifyPrefix    string `json:"notify_prefix,omitempty"`
	EmailSignature  string `json:"email_signature,omitempty"`
	CEFVendor       string `json:"cef_vendor,omitempty"`
	CEFProduct      string `json:"cef_product,omitempty"`
	MFAIssuer       string `json:"mfa_issuer,omitempty"`
	ReportTitle     string `json:"report_title,omitempty"`
	ReportFooter    string `json:"report_footer,omitempty"`
	ReportWatermark string `json:"report_watermark,omitempty"`

	// appliance operating system (GRUB, boot screen, banners, shell)
	OSProduct   string `json:"os_product,omitempty"`
	OSNotice    string `json:"os_notice,omitempty"`
	OSWelcome   string `json:"os_welcome,omitempty"`
	PromptLabel string `json:"prompt_label,omitempty"`

	// Cyber Resilience Act (Reg. (EU) 2024/2847): whoever places the product on
	// the market under this name is its manufacturer (art. 21) — see cra.go
	SecurityContact string `json:"security_contact,omitempty"` // single point of contact for vulnerabilities (art. 13(17))
	SupportEnd      string `json:"support_end,omitempty"`      // YYYY-MM, can only extend the built-in period
	EUContact       string `json:"eu_contact,omitempty"`       // authorised representative or importer in the Union
	DocsURL         string `json:"docs_url,omitempty"`         // user documentation (Annex II)
	DoCURL          string `json:"doc_url,omitempty"`          // EU declaration of conformity (Annex II (6))

	// fields the reseller's file forbids changing from the console
	Locked []string `json:"locked,omitempty"`

	Version string `json:"version"`
}

//go:embed brand.default.json
var defaultBrandJSON []byte

var Version = "1.9.0"

// LoadBrand reads the base brand: built-in defaults, then the reseller's file.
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

// Effective values used by the rest of the server.
func (b Brand) CEFVendorName() string  { return nz(b.CEFVendor, b.Vendor) }
func (b Brand) CEFProductName() string { return nz(b.CEFProduct, b.Name) }
func (b Brand) MFAIssuerName() string  { return nz(b.MFAIssuer, b.Short) }
func (b Brand) NotifyName() string     { return nz(b.NotifyPrefix, b.Name) }
