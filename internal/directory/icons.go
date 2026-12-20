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
	"time"

	"github.com/google/uuid"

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

// Icon is an uploaded image for launcher tiles.
type Icon struct {
	ID            uuid.UUID
	Version       int64
	CreateTime    time.Time
	UpdateTime    time.Time
	ContentType   string
	SHA256        []byte
	Width, Height int
	Size          int
	IconSpec
}

// Path is the icon's public URL path, named by its content.
func (i Icon) Path() string {
	return IconPathPrefix + hex.EncodeToString(i.SHA256) + "." + IconExtension(i.ContentType)
}

// IconSpec is what a caller may change about an icon: not its image, which
// a new upload replaces.
type IconSpec struct {
	Name   string // optional
	Labels map[string]string
}

func (s IconSpec) check() ([]byte, error) {
	if s.Name != "" {
		if err := ValidName(s.Name); err != nil {
			return nil, err
		}
	}
	return labelsJSON(s.Labels)
}

func iconFrom(i db.Icon) Icon {
	return Icon{
		ID: i.ID, Version: i.Version, CreateTime: i.CreateTime, UpdateTime: i.UpdateTime,
		ContentType: i.ContentType, SHA256: i.Sha256, Width: int(i.Width), Height: int(i.Height), Size: int(i.Size),
		IconSpec: IconSpec{Name: deref(i.Name), Labels: parseLabels(i.Labels)},
	}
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

// CreateIcon stores an uploaded image after CheckIcon accepts it.
func (d *Directory) CreateIcon(ctx context.Context, actor audit.Actor, contentType string, data []byte) (Icon, error) {
	data, w, h, err := CheckIcon(contentType, data)
	if err != nil {
		return Icon{}, err
	}
	sum := sha256.Sum256(data)
	var out Icon
	err = d.tx(ctx, func(q *db.Queries) error {
		i, err := q.CreateIcon(ctx, db.CreateIconParams{
			ID: newID(), ContentType: contentType, Sha256: sum[:],
			Width: int32(w), Height: int32(h), Size: int32(len(data)), //nolint:gosec // bounded by CheckIcon
		})
		if err != nil {
			return err
		}
		if err := q.CreateIconData(ctx, db.CreateIconDataParams{IconID: i.ID, Data: data}); err != nil {
			return err
		}
		out = iconFrom(i)
		return d.rec.Record(ctx, q, actor.Event("icon.create", "icon", i.ID.String(), map[string]any{
			"content_type": contentType, "sha256": hex.EncodeToString(sum[:]), "size": len(data),
		}))
	})
	return out, err
}

// GetIcon reads an icon's metadata.
func (d *Directory) GetIcon(ctx context.Context, id uuid.UUID) (Icon, error) {
	i, err := d.st.Queries().GetIcon(ctx, id)
	return iconFrom(i), mapErr(err)
}

// GetIconByName reads an icon by name.
func (d *Directory) GetIconByName(ctx context.Context, name string) (Icon, error) {
	i, err := d.st.Queries().GetIconByName(ctx, &name)
	return iconFrom(i), mapErr(err)
}

// ListIcons lists icons in creation order.
func (d *Directory) ListIcons(ctx context.Context, p Page) ([]Icon, error) {
	rows, err := d.st.Queries().ListIcons(ctx, db.ListIconsParams{After: p.After, Lim: p.limit()})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]Icon, len(rows))
	for i, r := range rows {
		out[i] = iconFrom(r)
	}
	return out, nil
}

// iconsByID reads the icons among ids, for launcher entries.
func iconsByID(ctx context.Context, q *db.Queries, ids []uuid.UUID) (map[uuid.UUID]Icon, error) {
	out := map[uuid.UUID]Icon{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := q.IconsByID(ctx, ids)
	for _, r := range rows {
		out[r.ID] = iconFrom(r)
	}
	return out, err
}

// UpdateIcon replaces an icon's name and labels if it is still at version.
func (d *Directory) UpdateIcon(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, spec IconSpec) (Icon, error) {
	labels, err := spec.check()
	if err != nil {
		return Icon{}, err
	}
	var out Icon
	err = d.tx(ctx, func(q *db.Queries) error {
		i, err := q.UpdateIcon(ctx, db.UpdateIconParams{ID: id, Version: version, Name: optional(spec.Name), Labels: labels})
		if err != nil {
			if errors.Is(mapErr(err), ErrNotFound) {
				return changed(ctx, func(ctx context.Context) error { _, err := q.GetIcon(ctx, id); return err })
			}
			return err
		}
		out = iconFrom(i)
		return d.rec.Record(ctx, q, actor.Event("icon.update", "icon", id.String(), map[string]any{"name": spec.Name}))
	})
	return out, err
}

// DeleteIcon deletes an icon if it is still at version. One an application
// or link uses cannot be deleted (ErrInUse).
func (d *Directory) DeleteIcon(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64) error {
	return d.tx(ctx, func(q *db.Queries) error {
		n, err := q.DeleteIcon(ctx, db.DeleteIconParams{ID: id, Version: version})
		if err != nil {
			return err
		}
		if n == 0 {
			return changed(ctx, func(ctx context.Context) error { _, err := q.GetIcon(ctx, id); return err })
		}
		return d.rec.Record(ctx, q, actor.Event("icon.delete", "icon", id.String(), nil))
	})
}

// IconContent returns the bytes of the icon with this SHA-256 and content
// type, for its public URL.
func (d *Directory) IconContent(ctx context.Context, sum []byte, contentType string) ([]byte, error) {
	data, err := d.st.Queries().IconContent(ctx, db.IconContentParams{Sha256: sum, ContentType: contentType})
	return data, mapErr(err)
}
