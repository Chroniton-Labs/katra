package directory_test

import (
	"bytes"
	"testing"

	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/directory/icontest"
)

func TestCheckIcon(t *testing.T) {
	png := icontest.PNG(64, 32)
	lossy := icontest.WebPLossy(48, 48)
	accept := []struct {
		name, contentType string
		data              []byte
		w, h              int
	}{
		{"png", directory.IconPNG, png, 64, 32},
		{"png at the limits", directory.IconPNG, icontest.PNG(1024, 16), 1024, 16},
		{"webp lossy", directory.IconWebP, lossy, 48, 48},
		{"webp lossless", directory.IconWebP, icontest.WebPLossless(17, 300), 17, 300},
		{"webp extended", directory.IconWebP, icontest.WebPExtended(128, 96), 128, 96},
		{"webp extended lossless", directory.IconWebP,
			icontest.RIFF(icontest.Chunk("VP8X", icontest.VP8X(20, 20)), icontest.Chunk("VP8L", icontest.VP8L(20, 20))), 20, 20},
	}
	for _, c := range accept {
		w, h, err := directory.CheckIcon(c.contentType, c.data)
		if err != nil || w != c.w || h != c.h {
			t.Errorf("%s: %dx%d, %v; want %dx%d", c.name, w, h, err, c.w, c.h)
		}
	}

	html := []byte("<!doctype html><script>alert(1)</script>")
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><script>alert(1)</script></svg>`)
	brokenCRC := bytes.Clone(png)
	brokenCRC[len(brokenCRC)-20] ^= 0xff
	riffLonger := bytes.Clone(lossy)
	riffLonger[4]++
	reject := []struct {
		name, contentType string
		data              []byte
	}{
		{"html as png", directory.IconPNG, html},
		{"html as webp", directory.IconWebP, html},
		{"svg", "image/svg+xml", svg},
		{"svg as png", directory.IconPNG, svg},
		{"gif", "image/gif", []byte("GIF89a\x10\x00\x10\x00\x00\x00\x00;")},
		{"png labelled webp", directory.IconWebP, png},
		{"webp labelled png", directory.IconPNG, lossy},
		{"png truncated", directory.IconPNG, png[:len(png)-10]},
		{"png truncated after the header", directory.IconPNG, png[:40]},
		{"png with a bad checksum", directory.IconPNG, brokenCRC},
		{"png then html", directory.IconPNG, append(bytes.Clone(png), html...)},
		{"webp truncated", directory.IconWebP, lossy[:len(lossy)-4]},
		{"webp then html", directory.IconWebP, append(bytes.Clone(lossy), html...)},
		{"webp whose size says more", directory.IconWebP, riffLonger},
		{"webp with no image", directory.IconWebP, icontest.RIFF(icontest.Chunk("VP8X", icontest.VP8X(20, 20)))},
		{"webp canvas and image differ", directory.IconWebP,
			icontest.RIFF(icontest.Chunk("VP8X", icontest.VP8X(20, 20)), icontest.Chunk("VP8 ", icontest.VP8(40, 40)))},
		{"webp animated", directory.IconWebP,
			icontest.RIFF(icontest.Chunk("VP8X", icontest.VP8X(20, 20)), icontest.Chunk("ANIM", make([]byte, 6)), icontest.Chunk("VP8 ", icontest.VP8(20, 20)))},
		{"webp not a key frame", directory.IconWebP, icontest.RIFF(icontest.Chunk("VP8 ", append([]byte{0x01}, icontest.VP8(20, 20)[1:]...)))},
		{"too small", directory.IconPNG, icontest.PNG(15, 32)},
		{"too large", directory.IconWebP, icontest.WebPLossless(1025, 64)},
		{"too many bytes", directory.IconPNG, append(bytes.Clone(png), make([]byte, directory.MaxIconBytes)...)},
		{"empty", directory.IconPNG, nil},
	}
	for _, c := range reject {
		if w, h, err := directory.CheckIcon(c.contentType, c.data); err == nil {
			t.Errorf("%s: accepted as %dx%d", c.name, w, h)
		}
	}
}
