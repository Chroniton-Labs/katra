package directory_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image/png"
	"math/rand/v2"
	"slices"
	"strings"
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
			a, err := d.SetApplicationIcon(ctx, admin, app.ID, v, directory.IconUpload{ContentType: directory.IconPNG, Data: images[i%2]})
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
			l, err := d.SetLinkIcon(ctx, admin, link.ID, v, directory.IconUpload{ContentType: directory.IconPNG, Data: images[(i+1)%2]})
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

// Changing an owner's icon and deleting the owner, both at the version they
// read, race: whichever goes second finds the owner changed (412) or gone
// (404), never a deadlock or another failure, and no image is left that
// nothing shows. Both lock the owner's row before any image's.
func TestIntegrationIconChangesRaceOwnerDeletes(t *testing.T) {
	t.Parallel()
	d, st := open(t)
	ctx := context.Background()
	images := [2][]byte{icontest.PNG(32, 32), icontest.PNG(48, 48)}
	settled := func(what string, err error) {
		t.Helper()
		if err != nil && !errors.Is(err, directory.ErrVersionMismatch) && !errors.Is(err, directory.ErrNotFound) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	race := func(change, del func() error) {
		t.Helper()
		var changeErr, delErr error
		var wg sync.WaitGroup
		wg.Go(func() { changeErr = change() })
		wg.Go(func() { delErr = del() })
		wg.Wait()
		settled("changing the icon", changeErr)
		settled("deleting the owner", delErr)
	}
	for i := range 20 {
		l := must[directory.Link](t)(d.CreateLink(ctx, admin, directory.LinkSpec{Name: "router", URL: "https://router.example/", Everyone: true}))
		l = must[directory.Link](t)(d.SetLinkIcon(ctx, admin, l.ID, l.Version, directory.IconUpload{ContentType: directory.IconPNG, Data: images[i%2]}))
		race(func() error { _, err := d.RemoveLinkIcon(ctx, admin, l.ID, l.Version); return err },
			func() error { return d.DeleteLink(ctx, admin, l.ID, l.Version) })
		if cur, err := d.GetLink(ctx, l.ID); err == nil {
			if err := d.DeleteLink(ctx, admin, l.ID, cur.Version); err != nil {
				t.Fatal(err)
			}
		}

		a := must[directory.Application](t)(d.CreateApplication(ctx, admin, directory.ApplicationSpec{
			Name: "wiki", Type: directory.AppSPA, RedirectURIs: []string{"https://wiki.example/cb"},
		}))
		a = must[directory.Application](t)(d.SetApplicationIcon(ctx, admin, a.ID, a.Version, directory.IconUpload{ContentType: directory.IconPNG, Data: images[i%2]}))
		race(func() error {
			_, err := d.SetApplicationIcon(ctx, admin, a.ID, a.Version, directory.IconUpload{ContentType: directory.IconPNG, Data: images[(i+1)%2]})
			return err
		}, func() error { return d.DeleteApplication(ctx, admin, a.ID, a.Version) })
		if cur, err := d.GetApplication(ctx, a.ID); err == nil {
			if err := d.DeleteApplication(ctx, admin, a.ID, cur.Version); err != nil {
				t.Fatal(err)
			}
		}

		var n int
		if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM icons`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("round %d: %d images stored with nothing showing them", i, n)
		}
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

// A PNG is stored encoded again, which can make it larger than what was
// uploaded: a grey image with a transparent shade is stored with four bytes
// a pixel, and noise does not compress. Within the limit as uploaded, over
// it as stored, it is refused.
func TestCheckIconRefusesPNGThatGrows(t *testing.T) {
	t.Parallel()
	// About 231 KB as uploaded, 373 KB as stored; the pixels are the same
	// every run.
	const side = 480
	noise := rand.NewChaCha8([32]byte{})
	raw := make([]byte, 0, side*(side+1))
	row := make([]byte, side)
	for range side {
		_, _ = noise.Read(row)
		raw = append(append(raw, 0), row...) // no filter, then the row
	}
	var idat bytes.Buffer
	z := zlib.NewWriter(&idat)
	_, _ = z.Write(raw)
	_ = z.Close()
	ihdr := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, side), side)
	ihdr = append(ihdr, 8, 0, 0, 0, 0) // 8-bit greyscale
	in := slices.Concat([]byte("\x89PNG\r\n\x1a\n"), pngChunk("IHDR", ihdr), pngChunk("tRNS", []byte{0, 0x80}),
		pngChunk("IDAT", idat.Bytes()), pngChunk("IEND", nil))
	if len(in) > directory.MaxIconBytes {
		t.Fatalf("the test image is %d bytes, over the limit as uploaded", len(in))
	}
	_, _, _, err := directory.CheckIcon(directory.IconPNG, in)
	var inv *directory.InvalidError
	if !errors.As(err, &inv) || inv.Field != "image" || !strings.Contains(inv.Reason, "re-encoded") {
		t.Fatalf("a PNG that grows past the limit: %v", err)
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
