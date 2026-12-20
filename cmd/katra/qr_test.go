package main

import (
	"strings"
	"testing"

	"rsc.io/qr"
)

// The terminal drawing must be exactly the encoder's bitmap, light and dark
// swapped back, with a quiet zone.
func TestWriteQRMatchesBitmap(t *testing.T) {
	t.Parallel()
	const text = "https://identity.example.com/invite#abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
	var b strings.Builder
	if err := writeQR(&b, text); err != nil {
		t.Fatal(err)
	}
	code, _ := qr.Encode(text, qr.M)
	const quiet = 2
	lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	for row, line := range lines {
		cells := []rune(strings.TrimPrefix(line, "  "))
		if len(cells) != code.Size+2*quiet {
			t.Fatalf("row %d has %d cells, want %d", row, len(cells), code.Size+2*quiet)
		}
		for col, c := range cells {
			x, y := col-quiet, row*2-quiet
			top := c == '█' || c == '▀'
			bottom := c == '█' || c == '▄'
			if top != light(code, x, y) || (y+1 < code.Size+quiet && bottom != light(code, x, y+1)) {
				t.Fatalf("module (%d,%d) drawn wrong", x, y)
			}
		}
	}

}

func light(c *qr.Code, x, y int) bool {
	if x < 0 || y < 0 || x >= c.Size || y >= c.Size {
		return true
	}
	return !c.Black(x, y)
}
