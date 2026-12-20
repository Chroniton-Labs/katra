// Package icontest makes icon images for tests: real PNGs, and WebP files
// whose RIFF container and bitstream headers are what an encoder writes (the
// compressed image data after the header is filler, which Katra never
// decodes).
package icontest

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
)

// PNG encodes a w×h image.
func PNG(w, h int) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{R: uint8(x), G: uint8(y), B: 0x80, A: 0xff}) //nolint:gosec // wraps on purpose
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// Chunk is one RIFF chunk, padded to an even length.
func Chunk(fourCC string, data []byte) []byte {
	out := append([]byte(fourCC), le32(uint32(len(data)))...) //nolint:gosec // test sizes
	out = append(out, data...)
	if len(data)%2 == 1 {
		out = append(out, 0)
	}
	return out
}

// RIFF wraps chunks in a RIFF WEBP container.
func RIFF(chunks ...[]byte) []byte {
	body := []byte("WEBP")
	for _, c := range chunks {
		body = append(body, c...)
	}
	return append(append([]byte("RIFF"), le32(uint32(len(body)))...), body...) //nolint:gosec // test sizes
}

// VP8 is a lossy key frame's bitstream of w×h.
func VP8(w, h int) []byte {
	d := []byte{0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a}
	d = binary.LittleEndian.AppendUint16(d, uint16(w)) //nolint:gosec // test sizes
	d = binary.LittleEndian.AppendUint16(d, uint16(h)) //nolint:gosec // test sizes
	return append(d, bytes.Repeat([]byte{0x5a}, 21)...)
}

// VP8L is a lossless bitstream of w×h.
func VP8L(w, h int) []byte {
	d := []byte{0x2f}
	d = binary.LittleEndian.AppendUint32(d, uint32(w-1)|uint32(h-1)<<14|1<<28) //nolint:gosec // test sizes
	return append(d, bytes.Repeat([]byte{0xa5}, 20)...)
}

// VP8X is an extended header for a w×h canvas with alpha.
func VP8X(w, h int) []byte {
	d := []byte{0x10, 0, 0, 0}
	d = append(d, le24(w-1)...)
	return append(d, le24(h-1)...)
}

// WebPLossy is a simple lossy WebP of w×h.
func WebPLossy(w, h int) []byte { return RIFF(Chunk("VP8 ", VP8(w, h))) }

// WebPLossless is a simple lossless WebP of w×h.
func WebPLossless(w, h int) []byte { return RIFF(Chunk("VP8L", VP8L(w, h))) }

// WebPExtended is an extended WebP of w×h: a VP8X header, an alpha chunk and
// a lossy image.
func WebPExtended(w, h int) []byte {
	return RIFF(Chunk("VP8X", VP8X(w, h)), Chunk("ALPH", []byte{0, 1, 2}), Chunk("VP8 ", VP8(w, h)))
}

func le32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func le24(v int) []byte { return le32(uint32(v))[:3] } //nolint:gosec // test sizes
