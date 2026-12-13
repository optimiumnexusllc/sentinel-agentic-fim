package sbom

import (
	"os"
	"strings"
	"testing"
)

func TestBuildSelf(t *testing.T) {
	self, ok := Self("test")
	if !ok {
		t.Skip("sans informations de construction")
	}
	exe, _ := os.Executable()
	bin, err := ReadBinary(exe)
	if err != nil || len(bin.SHA256) != 64 {
		t.Fatalf("ReadBinary : %v", err)
	}
	os.Setenv("SOURCE_DATE_EPOCH", "1765584000")
	d1 := Build(Product{Name: "P", Version: "1.0.0", Supplier: "S"}, []Binary{self, bin})
	d2 := Build(Product{Name: "P", Version: "1.0.0", Supplier: "S"}, []Binary{bin, self})
	if d1.SerialNumber != d2.SerialNumber || d1.Metadata.Timestamp != "2025-12-13T00:00:00Z" {
		t.Fatal("document non reproductible")
	}
	std := 0
	for _, c := range d1.Components {
		if strings.HasPrefix(c.PURL, "pkg:golang/stdlib@v") {
			std++
		}
	}
	if std != 1 || d1.Dependencies[0].Ref != "product" || len(d1.Dependencies[0].DependsOn) != 2 {
		t.Fatalf("composants : %+v", d1.Dependencies)
	}
}
