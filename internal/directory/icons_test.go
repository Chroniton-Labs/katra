package directory_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"image/png"
	"slices"
	"sync"
	"testing"

	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/directory/icontest"
)

// Two owners swapping the same two images back and forth at once neither
// deadlock nor fail, and every image stored is one something shows: each
// change locks both images' rows in the same order, and the old image is
// deleted only once nothing shows it.
func TestIntegrationIconSwapsConcurrently(t *testing.T) {
	t.Parallel()
	d, st := open(t)
	ctx := context.Background()
	app := must[directory.Application](t)(d.CreateApplication(ctx, admin, directory.ApplicationSpec{
		Name: "wiki", Type: directory.AppSPA, RedirectURIs: []string{"https://wiki.example/cb"},
	}))
	link := must[directory.Link](t)(d.CreateLink(ctx, admin, directory.LinkSpec{Name: "router", URL: "https://router.example/", Everyone: true}))
	images := [2][]byte{icontest.PNG(32, 32), icontest.PNG(48, 48)}
	stored := func() int {
		t.Helper()
		var n int
		if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM icons`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	const rounds = 25
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Go(func() {
		v := app.Version
		for i := range rounds {
			a, err := d.SetApplicationIcon(ctx, admin, app.ID, v, directory.IconPNG, images[i%2])
			if err != nil {
				errs <- err
				return
			}
			v = a.Version
		}
		app.Version = v
	})
	wg.Go(func() {
		v := link.Version
		for i := range rounds {
			l, err := d.SetLinkIcon(ctx, admin, link.ID, v, directory.IconPNG, images[(i+1)%2])
			if err != nil {
				errs <- err
				return
			}
			v = l.Version
		}
		link.Version = v
	})
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if n := stored(); n != 2 {
		t.Fatalf("%d images stored, want the 2 shown", n)
	}
	if _, err := d.RemoveApplicationIcon(ctx, admin, app.ID, app.Version); err != nil {
		t.Fatal(err)
	}
	if n := stored(); n != 1 {
		t.Fatalf("%d images stored, want the link's only", n)
	}
	if err := d.DeleteLink(ctx, admin, link.ID, link.Version); err != nil {
		t.Fatal(err)
	}
	if n := stored(); n != 0 {
		t.Fatalf("%d images stored with nothing showing them", n)
	}
}

func TestCheckIcon(t *testing.T) {
	t.Parallel()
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
		_, w, h, err := directory.CheckIcon(c.contentType, c.data)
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
		{"webp with EXIF", directory.IconWebP,
			icontest.RIFF(icontest.Chunk("VP8X", icontest.VP8X(20, 20)), icontest.Chunk("VP8 ", icontest.VP8(20, 20)), icontest.Chunk("EXIF", []byte("Exif\x00\x00")))},
		{"webp with XMP", directory.IconWebP,
			icontest.RIFF(icontest.Chunk("VP8X", icontest.VP8X(20, 20)), icontest.Chunk("XMP ", []byte("<x/>")), icontest.Chunk("VP8 ", icontest.VP8(20, 20)))},
		{"webp with ICC", directory.IconWebP,
			icontest.RIFF(icontest.Chunk("VP8X", icontest.VP8X(20, 20)), icontest.Chunk("ICCP", make([]byte, 8)), icontest.Chunk("VP8 ", icontest.VP8(20, 20)))},
		{"webp with an unknown chunk", directory.IconWebP,
			icontest.RIFF(icontest.Chunk("VP8X", icontest.VP8X(20, 20)), icontest.Chunk("VP8 ", icontest.VP8(20, 20)), icontest.Chunk("ZZZZ", []byte("x")))},
		{"webp with a zip in a chunk", directory.IconWebP,
			icontest.RIFF(icontest.Chunk("VP8X", icontest.VP8X(20, 20)), icontest.Chunk("VP8 ", icontest.VP8(20, 20)), icontest.Chunk("JUNK", zipEnd))},
		{"webp with VP8X twice", directory.IconWebP,
			icontest.RIFF(icontest.Chunk("VP8X", icontest.VP8X(20, 20)), icontest.Chunk("VP8X", icontest.VP8X(20, 20)), icontest.Chunk("VP8 ", icontest.VP8(20, 20)))},
		{"too small", directory.IconPNG, icontest.PNG(15, 32)},
		{"too large", directory.IconWebP, icontest.WebPLossless(1025, 64)},
		{"too many bytes", directory.IconPNG, append(bytes.Clone(png), make([]byte, directory.MaxIconBytes)...)},
		{"empty", directory.IconPNG, nil},
	}
	for _, c := range reject {
		if _, w, h, err := directory.CheckIcon(c.contentType, c.data); err == nil {
			t.Errorf("%s: accepted as %dx%d", c.name, w, h)
		}
	}

}

// zipEnd is an empty ZIP archive: only its end-of-central-directory record,
// whose comment may run to the end of a file.
var zipEnd = []byte("PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")

// pngChunk is a PNG chunk of type typ with its CRC.
func pngChunk(typ string, data []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(data))) //nolint:gosec // small test data
	out = append(out, typ...)
	out = append(out, data...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[4:]))
}

// withChunk inserts a chunk into a PNG just after its IHDR.
func withChunk(png, chunk []byte) []byte {
	const afterIHDR = 8 + 12 + 13
	return slices.Concat(png[:afterIHDR], chunk, png[afterIHDR:])
}

// TestCheckIconStripsPNG: what is stored of a PNG is its pixels encoded
// again, so a text chunk or a ZIP hidden in one does not survive.
func TestCheckIconStripsPNG(t *testing.T) {
	t.Parallel()
	src := icontest.PNG(32, 32)
	for name, chunk := range map[string][]byte{
		"tEXt":           pngChunk("tEXt", []byte("Comment\x00<script>alert(1)</script>")),
		"zip in a chunk": pngChunk("zzZz", zipEnd),
	} {
		in := withChunk(src, chunk)
		stored, w, h, err := directory.CheckIcon(directory.IconPNG, in)
		if err != nil || w != 32 || h != 32 {
			t.Fatalf("%s: %dx%d, %v", name, w, h, err)
		}
		if bytes.Contains(stored, chunk[4:8]) || bytes.Contains(stored, []byte("PK\x05\x06")) || bytes.Contains(stored, []byte("<script>")) {
			t.Errorf("%s: the chunk was stored", name)
		}
		img, err := png.Decode(bytes.NewReader(stored))
		if err != nil || img.Bounds().Dx() != 32 || img.Bounds().Dy() != 32 {
			t.Errorf("%s: stored image does not decode: %v", name, err)
		}
	}

}
