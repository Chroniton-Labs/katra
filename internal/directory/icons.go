package directory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"image/png"
	"slices"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Icon formats: PNG and WebP only (DESIGN.md section 11). SVG is refused: it
// is a document that can carry script, not an image.
const (
	IconPNG  = "image/png"
	IconWebP = "image/webp"
)

// Icon limits.
const (
	MaxIconBytes  = 256 << 10
	MinIconPixels = 16
	MaxIconPixels = 1024
)

// IconPathPrefix is where icons are served, outside the management API and
// with no authentication: /icons/<sha256>.<png|webp>.
const IconPathPrefix = "/icons/"

// IconExtension is the file extension of an icon's public URL.
func IconExtension(contentType string) string {
	if contentType == IconWebP {
		return "webp"
	}
	return "png"
}

// Icon is the image an application or link shows on its launcher tile,
// named by its content. It belongs to its owner, which sets and removes it
// as part of itself; the image is stored once however many owners show it,
// and deleted once none does.
type Icon struct {
	SHA256      []byte
	ContentType string
}

// Path is the icon's public URL path, named by its content.
func (i Icon) Path() string {
	return IconPathPrefix + hex.EncodeToString(i.SHA256) + "." + IconExtension(i.ContentType)
}

// iconOf is the icon an owner's columns name, or nil for none.
func iconOf(sum []byte, contentType *string) *Icon {
	if sum == nil || contentType == nil {
		return nil
	}
	return &Icon{SHA256: sum, ContentType: *contentType}
}

// iconImage is an uploaded image that CheckIcon accepted, ready to store.
type iconImage struct {
	Icon
	data          []byte
	width, height int
	library       string
}

// IconUpload is an image to make an owner's icon, as itself. Library is its
// reference in the icon library when it was chosen there, for the audit log.
type IconUpload struct {
	ContentType string
	Data        []byte
	Library     string
}

func newIconImage(up IconUpload) (*iconImage, error) {
	stored, w, h, err := CheckIcon(up.ContentType, up.Data)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(stored)
	return &iconImage{Icon: Icon{SHA256: sum[:], ContentType: up.ContentType}, data: stored, width: w, height: h, library: up.Library}, nil
}

// columns are the owner's icon columns for img, NULL for none.
func (img *iconImage) columns() ([]byte, *string) {
	if img == nil {
		return nil, nil
	}
	return img.SHA256, &img.ContentType
}

// iconEvent is the audit event for an owner (of kind "application" or
// "link") taking up img, or removing its icon when img is nil.
func iconEvent(actor audit.Actor, kind, id string, img *iconImage) audit.Event {
	if img == nil {
		return actor.Event(kind+".icon.remove", kind, id, nil)
	}
	details := map[string]any{
		"content_type": img.ContentType, "sha256": hex.EncodeToString(img.SHA256), "size": len(img.data),
		"width": img.width, "height": img.height,
	}
	if img.library != "" {
		details["library"] = img.library
	}
	return actor.Event(kind+".icon.set", kind, id, details)
}

// CheckIcon checks that data is a whole PNG or WebP image of contentType,
// of a size Katra accepts, and returns the bytes to store and serve and the
// image's dimensions. A file of one type labelled as another, a truncated
// one, or one with anything after its end is refused. A PNG is decoded and
// encoded again, so only its pixels are kept: no ancillary chunk reaches a
// browser. A WebP is not decoded; it is kept as uploaded only if every chunk
// is image data (VP8, VP8L, ALPH) or its extended header (VP8X): metadata
// (EXIF, XMP, ICCP) and anything unknown are refused. Bytes inside the
// bitstream itself are not checked beyond its header.
func CheckIcon(contentType string, data []byte) (stored []byte, width, height int, err error) {
	if len(data) > MaxIconBytes {
		return nil, 0, 0, invalid("image", "at most %d bytes", MaxIconBytes)
	}
	switch contentType {
	case IconPNG:
		stored, width, height, err = checkPNG(data)
	case IconWebP:
		stored = data
		width, height, err = checkWebP(data)
	default:
		return nil, 0, 0, invalid("image", "PNG or WebP only")
	}
	if err != nil {
		return nil, 0, 0, invalid("image", "not a whole %s image: %s", contentType, err)
	}
	if len(stored) > MaxIconBytes {
		return nil, 0, 0, invalid("image", "%d bytes once re-encoded; at most %d", len(stored), MaxIconBytes)
	}
	if width < MinIconPixels || height < MinIconPixels || width > MaxIconPixels || height > MaxIconPixels {
		return nil, 0, 0, invalid("image", "%dx%d pixels; each side must be %d to %d", width, height, MinIconPixels, MaxIconPixels)
	}
	return stored, width, height, nil
}

var pngSignature = []byte("\x89PNG\r\n\x1a\n")

// checkPNG walks the chunks from the signature to IEND, checking each CRC
// and that IEND is the last byte, then decodes the image (the header alone
// would pass a truncated file) and encodes it again.
func checkPNG(data []byte) ([]byte, int, int, error) {
	if !bytes.HasPrefix(data, pngSignature) {
		return nil, 0, 0, errors.New("no PNG signature")
	}
	rest := data[len(pngSignature):]
	for {
		if len(rest) < 12 {
			return nil, 0, 0, errors.New("truncated")
		}
		n := binary.BigEndian.Uint32(rest)
		if uint64(n)+12 > uint64(len(rest)) {
			return nil, 0, 0, errors.New("truncated")
		}
		chunk := rest[4 : 8+n]
		if crc32.ChecksumIEEE(chunk) != binary.BigEndian.Uint32(rest[8+n:]) {
			return nil, 0, 0, errors.New("a chunk's checksum is wrong")
		}
		rest = rest[12+n:]
		if string(chunk[:4]) == "IEND" {
			break
		}
	}
	if len(rest) > 0 {
		return nil, 0, 0, errors.New("data after the end")
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, 0, 0, err
	}
	// Small enough to decode: at most MaxIconPixels square, checked first.
	if cfg.Width < MinIconPixels || cfg.Height < MinIconPixels || cfg.Width > MaxIconPixels || cfg.Height > MaxIconPixels {
		return nil, cfg.Width, cfg.Height, nil
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, 0, 0, err
	}
	var out bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&out, img); err != nil {
		return nil, 0, 0, err
	}
	return out.Bytes(), cfg.Width, cfg.Height, nil
}

// webpChunks are the RIFF chunks a still WebP icon may hold.
var webpChunks = []string{"VP8X", "VP8 ", "VP8L", "ALPH"}

// checkWebP parses the RIFF container: its size must be the file's, its
// chunks must fill it exactly, and the image is a still VP8 (lossy) or VP8L
// (lossless) bitstream, alone or after a VP8X (extended) header whose
// canvas matches it. The dimensions come from the bitstream's header.
func checkWebP(data []byte) (int, int, error) {
	if len(data) < 12 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return 0, 0, errors.New("no RIFF WEBP header")
	}
	if uint64(binary.LittleEndian.Uint32(data[4:]))+8 != uint64(len(data)) {
		return 0, 0, errors.New("the RIFF size is not the file's: truncated, or data after the end")
	}
	var chunks []riffChunk
	for rest := data[12:]; len(rest) > 0; {
		if len(rest) < 8 {
			return 0, 0, errors.New("truncated")
		}
		n := uint64(binary.LittleEndian.Uint32(rest[4:]))
		padded := n + n&1
		if 8+padded > uint64(len(rest)) {
			return 0, 0, errors.New("truncated")
		}
		c := riffChunk{string(rest[:4]), rest[8 : 8+n]}
		switch {
		case c.fourCC == "ANIM" || c.fourCC == "ANMF":
			return 0, 0, errors.New("animated WebP is not accepted")
		case !slices.Contains(webpChunks, c.fourCC):
			return 0, 0, fmt.Errorf("a %q chunk: only VP8X, VP8, VP8L and ALPH are accepted", c.fourCC)
		case c.fourCC == "VP8X" && len(chunks) > 0:
			return 0, 0, errors.New("VP8X is not the first chunk")
		}
		chunks = append(chunks, c)
		rest = rest[8+padded:]
	}
	if len(chunks) == 0 {
		return 0, 0, errors.New("no image")
	}
	first := chunks[0]
	if first.fourCC != "VP8X" {
		if len(chunks) != 1 {
			return 0, 0, errors.New("a simple WebP has one chunk")
		}
		return webpBitstream(first)
	}
	if len(first.data) < 10 {
		return 0, 0, errors.New("short VP8X header")
	}
	canvasW := int(uint32(first.data[4])|uint32(first.data[5])<<8|uint32(first.data[6])<<16) + 1
	canvasH := int(uint32(first.data[7])|uint32(first.data[8])<<8|uint32(first.data[9])<<16) + 1
	var image *riffChunk
	for i, c := range chunks[1:] {
		switch c.fourCC {
		case "VP8 ", "VP8L":
			if image != nil {
				return 0, 0, errors.New("more than one image")
			}
			image = &chunks[i+1]
		}
	}
	if image == nil {
		return 0, 0, errors.New("no VP8 or VP8L image")
	}
	w, h, err := webpBitstream(*image)
	if err != nil {
		return 0, 0, err
	}
	if w != canvasW || h != canvasH {
		return 0, 0, errors.New("the canvas and the image differ in size")
	}
	return w, h, nil
}

type riffChunk struct {
	fourCC string
	data   []byte
}

// webpBitstream reads the dimensions from a VP8 or VP8L chunk's header.
func webpBitstream(c riffChunk) (int, int, error) {
	d := c.data
	switch c.fourCC {
	case "VP8 ":
		// A key frame: a 3-byte frame tag (bit 0 clear), the start code
		// 9d 01 2a, then 14-bit width and height.
		if len(d) < 10 || d[0]&1 != 0 || d[3] != 0x9d || d[4] != 0x01 || d[5] != 0x2a {
			return 0, 0, errors.New("not a VP8 key frame")
		}
		return int(binary.LittleEndian.Uint16(d[6:]) & 0x3fff), int(binary.LittleEndian.Uint16(d[8:]) & 0x3fff), nil
	case "VP8L":
		// The signature 0x2f, then 14-bit width-1 and height-1, an alpha
		// bit and a 3-bit version that must be 0.
		if len(d) < 5 || d[0] != 0x2f {
			return 0, 0, errors.New("not a VP8L bitstream")
		}
		bits := binary.LittleEndian.Uint32(d[1:])
		if bits>>29 != 0 {
			return 0, 0, errors.New("unknown VP8L version")
		}
		return int(bits&0x3fff) + 1, int(bits>>14&0x3fff) + 1, nil
	}
	return 0, 0, errors.New("no VP8 or VP8L image")
}

// changeIcon makes an owner at version show next, or no icon when next is
// nil, in the transaction q. at locks the owner's row and reads the icon it
// shows at version (pgx.ErrNoRows when it is not at it), set points the
// owner's columns at next and moves its version on, and exists tells a
// missing owner from a stale version. next's image is stored unless it
// already is, and the owner's old one is deleted if nothing shows it any
// more. Every path takes the owner's row first, then the images' rows in
// the order of their hashes: a change and a deletion of the same owner
// wait for each other, and so do two owners swapping the same two images,
// instead of deadlocking.
func changeIcon[R any](ctx context.Context, q *db.Queries, next *iconImage, at func() (*Icon, error),
	set func(sum []byte, contentType *string) (R, error), exists func(context.Context) error) (R, error) {
	var zero R
	notAt := func(err error) error {
		if errors.Is(mapErr(err), ErrNotFound) {
			return changed(ctx, exists)
		}
		return err
	}
	old, err := at()
	if err != nil {
		return zero, notAt(err)
	}
	release := old != nil && (next == nil || old.ContentType != next.ContentType || !bytes.Equal(old.SHA256, next.SHA256))
	oldFirst := release && (next == nil || bytes.Compare(old.SHA256, next.SHA256) <= 0)
	if oldFirst {
		if err := lockIcon(ctx, q, *old); err != nil {
			return zero, err
		}
	}
	if next != nil {
		if err := q.PutIcon(ctx, db.PutIconParams{
			Sha256: next.SHA256, ContentType: next.ContentType, Data: next.data,
			Width: int32(next.width), Height: int32(next.height), Size: int32(len(next.data)), //nolint:gosec // bounded by CheckIcon
		}); err != nil {
			return zero, err
		}
	}
	if release && !oldFirst {
		if err := lockIcon(ctx, q, *old); err != nil {
			return zero, err
		}
	}
	r, err := set(next.columns())
	if err != nil {
		return zero, notAt(err)
	}
	if release {
		if err := deleteIconIfUnused(ctx, q, *old); err != nil {
			return zero, err
		}
	}
	return r, nil
}

// releaseIcon deletes the image of an owner just deleted (its row, locked
// by the deletion, comes first), unless something else shows it; old nil
// is none.
func releaseIcon(ctx context.Context, q *db.Queries, old *Icon) error {
	if old == nil {
		return nil
	}
	if err := lockIcon(ctx, q, *old); err != nil {
		return err
	}
	return deleteIconIfUnused(ctx, q, *old)
}

// lockIcon locks an image's row before deleteIconIfUnused decides on it, in
// a statement of its own: in READ COMMITTED, the next statement then sees
// every owner that took the image up before the lock was granted.
func lockIcon(ctx context.Context, q *db.Queries, i Icon) error {
	return q.LockIcon(ctx, db.LockIconParams{Sha256: i.SHA256, ContentType: i.ContentType})
}

func deleteIconIfUnused(ctx context.Context, q *db.Queries, i Icon) error {
	return q.DeleteIconIfUnused(ctx, db.DeleteIconIfUnusedParams{Sha256: i.SHA256, ContentType: i.ContentType})
}

// IconContent returns the bytes of the icon with this SHA-256 and content
// type, for its public URL.
func (d *Directory) IconContent(ctx context.Context, sum []byte, contentType string) ([]byte, error) {
	data, err := d.st.Queries().IconContent(ctx, db.IconContentParams{Sha256: sum, ContentType: contentType})
	return data, mapErr(err)
}
