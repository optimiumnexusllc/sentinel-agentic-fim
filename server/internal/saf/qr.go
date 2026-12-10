// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Dependency-free QR Code generator (ISO/IEC 18004: byte mode, error
// correction level M, versions 1-40, automatic mask selection), used to
// enrol authenticator apps (otpauth:// URI) without any third-party asset.

package saf

import (
	"fmt"
	"strings"
)

var qrEccPerBlockM = [41]int{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28}
var qrBlocksM = [41]int{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49}

// QR is a generated symbol; Modules[y][x] is true for dark modules.
type QR struct {
	Version int
	Size    int
	Modules [][]bool
	fn      [][]bool
}

func qrRawModules(ver int) int {
	r := (16*ver+128)*ver + 64
	if ver >= 2 {
		n := ver/7 + 2
		r -= (25*n-10)*n - 55
		if ver >= 7 {
			r -= 36
		}
	}
	return r
}

func qrDataCodewords(ver int) int {
	return qrRawModules(ver)/8 - qrEccPerBlockM[ver]*qrBlocksM[ver]
}

func gfMul(x, y byte) byte {
	var z int
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11D)
		z ^= int((y>>uint(i))&1) * int(x)
	}
	return byte(z)
}

func rsDivisor(degree int) []byte {
	res := make([]byte, degree)
	res[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := range res {
			res[j] = gfMul(res[j], root)
			if j+1 < len(res) {
				res[j] ^= res[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return res
}

func rsRemainder(data, div []byte) []byte {
	res := make([]byte, len(div))
	for _, b := range data {
		f := b ^ res[0]
		copy(res, res[1:])
		res[len(res)-1] = 0
		for i := range res {
			res[i] ^= gfMul(div[i], f)
		}
	}
	return res
}

// EncodeQR encodes text (byte mode, ECC M).
func EncodeQR(text string) (*QR, error) {
	data := []byte(text)
	ver := 0
	for v := 1; v <= 40; v++ {
		ccBits := 8
		if v >= 10 {
			ccBits = 16
		}
		if 4+ccBits+8*len(data) <= qrDataCodewords(v)*8 {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, fmt.Errorf("texte trop long pour un QR code")
	}
	// --- bit stream
	var bits []bool
	put := func(v uint, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, (v>>uint(i))&1 == 1)
		}
	}
	put(4, 4)
	if ver >= 10 {
		put(uint(len(data)), 16)
	} else {
		put(uint(len(data)), 8)
	}
	for _, b := range data {
		put(uint(b), 8)
	}
	capBits := qrDataCodewords(ver) * 8
	put(0, min(4, capBits-len(bits)))
	put(0, (8-len(bits)%8)%8)
	for pad := uint(0xEC); len(bits) < capBits; pad ^= 0xEC ^ 0x11 {
		put(pad, 8)
	}
	dataCW := make([]byte, len(bits)/8)
	for i, b := range bits {
		if b {
			dataCW[i>>3] |= 1 << uint(7-(i&7))
		}
	}
	// --- error correction and interleaving
	nBlocks, eccLen := qrBlocksM[ver], qrEccPerBlockM[ver]
	raw := qrRawModules(ver) / 8
	nShort := nBlocks - raw%nBlocks
	shortLen := raw / nBlocks
	div := rsDivisor(eccLen)
	var blocks [][]byte
	k := 0
	for i := 0; i < nBlocks; i++ {
		dl := shortLen - eccLen
		if i >= nShort {
			dl++
		}
		dat := dataCW[k : k+dl]
		k += dl
		blk := append([]byte(nil), dat...)
		ecc := rsRemainder(dat, div)
		if i < nShort {
			blk = append(blk, 0) // placeholder to align columns
		}
		blk = append(blk, ecc...)
		blocks = append(blocks, blk)
	}
	var final []byte
	for i := 0; i < len(blocks[0]); i++ {
		for j, blk := range blocks {
			if i != shortLen-eccLen || j >= nShort {
				final = append(final, blk[i])
			}
		}
	}
	// --- matrix
	size := ver*4 + 17
	q := &QR{Version: ver, Size: size}
	q.Modules, q.fn = make([][]bool, size), make([][]bool, size)
	for i := range q.Modules {
		q.Modules[i], q.fn[i] = make([]bool, size), make([]bool, size)
	}
	q.drawFunctionPatterns()
	i := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = size - 1 - vert
				}
				if !q.fn[y][x] && i < len(final)*8 {
					q.Modules[y][x] = (final[i>>3]>>uint(7-(i&7)))&1 == 1
					i++
				}
			}
		}
	}
	// --- mask selection (lowest penalty)
	best, bestPen := 0, -1
	for m := 0; m < 8; m++ {
		q.applyMask(m)
		q.drawFormat(m)
		if p := q.penalty(); bestPen < 0 || p < bestPen {
			best, bestPen = m, p
		}
		q.applyMask(m) // XOR again to undo
	}
	q.applyMask(best)
	q.drawFormat(best)
	return q, nil
}

func (q *QR) set(x, y int, dark bool) {
	q.Modules[y][x] = dark
	q.fn[y][x] = true
}

func (q *QR) drawFunctionPatterns() {
	n := q.Size
	for i := 0; i < n; i++ {
		q.set(6, i, i%2 == 0)
		q.set(i, 6, i%2 == 0)
	}
	finder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := cx+dx, cy+dy
				if x < 0 || y < 0 || x >= n || y >= n {
					continue
				}
				d := max(abs(dx), abs(dy))
				q.set(x, y, d != 2 && d != 4)
			}
		}
	}
	finder(3, 3)
	finder(n-4, 3)
	finder(3, n-4)
	if q.Version > 1 {
		na := q.Version/7 + 2
		step := 26
		if q.Version != 32 {
			step = (q.Version*4 + na*2 + 1) / (na*2 - 2) * 2
		}
		pos := make([]int, na)
		pos[0] = 6
		for i, p := na-1, n-7; i >= 1; i, p = i-1, p-step {
			pos[i] = p
		}
		for i := 0; i < na; i++ {
			for j := 0; j < na; j++ {
				if (i == 0 && j == 0) || (i == 0 && j == na-1) || (i == na-1 && j == 0) {
					continue
				}
				for dy := -2; dy <= 2; dy++ {
					for dx := -2; dx <= 2; dx++ {
						q.set(pos[i]+dx, pos[j]+dy, max(abs(dx), abs(dy)) != 1)
					}
				}
			}
		}
	}
	q.drawFormat(0) // reserve format areas
	if q.Version >= 7 {
		rem := q.Version
		for i := 0; i < 12; i++ {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		bits := q.Version<<12 | rem
		for i := 0; i < 18; i++ {
			b := (bits>>uint(i))&1 == 1
			a, c := n-11+i%3, i/3
			q.set(a, c, b)
			q.set(c, a, b)
		}
	}
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func (q *QR) drawFormat(mask int) {
	data := 0<<3 | mask // ECC level M = 0b00
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412
	b := func(i int) bool { return (bits>>uint(i))&1 == 1 }
	for i := 0; i <= 5; i++ {
		q.set(8, i, b(i))
	}
	q.set(8, 7, b(6))
	q.set(8, 8, b(7))
	q.set(7, 8, b(8))
	for i := 9; i < 15; i++ {
		q.set(14-i, 8, b(i))
	}
	n := q.Size
	for i := 0; i < 8; i++ {
		q.set(n-1-i, 8, b(i))
	}
	for i := 8; i < 15; i++ {
		q.set(8, n-15+i, b(i))
	}
	q.set(8, n-8, true)
}

func (q *QR) applyMask(m int) {
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			var inv bool
			switch m {
			case 0:
				inv = (x+y)%2 == 0
			case 1:
				inv = y%2 == 0
			case 2:
				inv = x%3 == 0
			case 3:
				inv = (x+y)%3 == 0
			case 4:
				inv = (x/3+y/2)%2 == 0
			case 5:
				inv = x*y%2+x*y%3 == 0
			case 6:
				inv = (x*y%2+x*y%3)%2 == 0
			case 7:
				inv = ((x+y)%2+x*y%3)%2 == 0
			}
			if inv && !q.fn[y][x] {
				q.Modules[y][x] = !q.Modules[y][x]
			}
		}
	}
}

// penalty implements rules N1, N2 and N4 of the standard (enough to pick a
// readable mask; every mask produces a valid symbol).
func (q *QR) penalty() int {
	n, p, dark := q.Size, 0, 0
	for y := 0; y < n; y++ {
		runX, runY := 1, 1
		for x := 0; x < n; x++ {
			if q.Modules[y][x] {
				dark++
			}
			if x > 0 {
				if q.Modules[y][x] == q.Modules[y][x-1] {
					runX++
					if runX == 5 {
						p += 3
					} else if runX > 5 {
						p++
					}
				} else {
					runX = 1
				}
				if q.Modules[x][y] == q.Modules[x-1][y] {
					runY++
					if runY == 5 {
						p += 3
					} else if runY > 5 {
						p++
					}
				} else {
					runY = 1
				}
			}
			if x > 0 && y > 0 {
				c := q.Modules[y][x]
				if c == q.Modules[y][x-1] && c == q.Modules[y-1][x] && c == q.Modules[y-1][x-1] {
					p += 3
				}
			}
		}
	}
	total := n * n
	k := (abs(dark*20-total*10) + total - 1) / total
	return p + max(0, k-1)*10
}

// SVG renders the symbol with a 4-module quiet zone.
func (q *QR) SVG(px int) string {
	n := q.Size + 8
	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" shape-rendering="crispEdges"><rect width="100%%" height="100%%" fill="#fff"/><path fill="#000" d="`, n, n, px, px)
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.Modules[y][x] {
				fmt.Fprintf(&sb, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	sb.WriteString(`"/></svg>`)
	return sb.String()
}
