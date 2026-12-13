package saf

import (
	"encoding/xml"
	"regexp"
	"strings"
	"testing"
)

var onAttr = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)

// A white-label logo is uploaded by an administrator and rendered in every
// browser of the console: whatever the input, the sanitised SVG holds no
// script, event handler, foreign content or external reference.
func FuzzSanitizeSVG(f *testing.F) {
	for _, s := range []string{
		`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(2)</script><circle r="3"/></svg>`,
		`<svg><a href="javascript:alert(1)"><path d="M0 0"/></a><use href="https://x/y#a"/></svg>`,
		`<svg><style>@import url(https://x/a.css);</style><rect style="fill:url(https://x)"/></svg>`,
		`<svg><foreignObject><div onclick="x()">x</div></foreignObject></svg>`,
		`<svg><animate attributeName="href" to="javascript:alert(1)"/><set attributeName="onclick" to="x()"/></svg>`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out, _, err := sanitizeSVG(in)
		if err != nil {
			return
		}
		// the browser parses the output: inspect it as XML, as it would
		d := xml.NewDecoder(strings.NewReader(string(out)))
		d.Strict = false
		for {
			tok, err := d.Token()
			if err != nil {
				break
			}
			switch e := tok.(type) {
			case xml.StartElement:
				n := strings.ToLower(e.Name.Local)
				if n == "script" || n == "foreignobject" || n == "iframe" || n == "object" || n == "embed" {
					t.Fatalf("élément %s conservé : %q", n, out)
				}
				for _, a := range e.Attr {
					an, av := strings.ToLower(a.Name.Local), strings.ToLower(strings.Join(strings.Fields(a.Value), ""))
					if strings.HasPrefix(an, "on") {
						t.Fatalf("gestionnaire %s conservé : %q", an, out)
					}
					if strings.Contains(av, "javascript:") || strings.Contains(av, "data:text/html") {
						t.Fatalf("URL active conservée dans %s : %q", an, out)
					}
					if (an == "href" || an == "src") && av != "" && !strings.HasPrefix(av, "#") && !strings.HasPrefix(av, "data:image/") {
						t.Fatalf("référence externe conservée (%s=%s) : %q", an, av, out)
					}
				}
			}
		}
		if onAttr.Match(out) && !strings.Contains(string(out), "<style") {
			t.Fatalf("motif on…= dans la sortie : %q", out)
		}
	})
}

// An imported SBOM comes from a pipeline the bank does not control: parsing
// never panics, whatever the bytes.
func FuzzParseSBOM(f *testing.F) {
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"a","version":"1"}},"components":[{"name":"b","version":"2","hashes":[{"alg":"SHA-256","content":"00"}]}]}`))
	f.Add([]byte(`{"spdxVersion":"SPDX-2.3","name":"x","packages":[{"name":"p","checksums":[{"algorithm":"SHA256","checksumValue":"00"}]}],"files":[{"fileName":"./a","checksums":[{"algorithm":"SHA256","checksumValue":"ab"}]}]}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		parseSBOM(in)
	})
}
