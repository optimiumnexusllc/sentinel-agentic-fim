// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"image"
	"image/color"
	"image/png"
	"os"
	"strings"
	"testing"
)

func qrPNG(q *QR, path string, scale int) error {
	n := (q.Size + 8) * scale
	img := image.NewGray(image.Rect(0, 0, n, n))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.Modules[y][x] {
				for dy := 0; dy < scale; dy++ {
					for dx := 0; dx < scale; dx++ {
						img.SetGray((x+4)*scale+dx, (y+4)*scale+dy, color.Gray{0})
					}
				}
			}
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, img)
}

// TestQRExport writes symbols for the independent decoder check (QR_OUT).
func TestQRExport(t *testing.T) {
	out := os.Getenv("QR_OUT")
	texts := []string{"HELLO", "otpauth://totp/SENTINEL:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=SENTINEL&algorithm=SHA1&digits=6&period=30",
		strings.Repeat("Donnees bancaires ", 27), strings.Repeat("x", 600), "é€ accentué"}
	for i, s := range texts {
		q, err := EncodeQR(s)
		if err != nil {
			t.Fatal(err)
		}
		if out != "" {
			os.WriteFile(out+"/"+string(rune('a'+i))+".txt", []byte(s), 0o644)
			if err := qrPNG(q, out+"/"+string(rune('a'+i))+".png", 6); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("v%d size %d len %d", q.Version, q.Size, len(s))
	}
}
