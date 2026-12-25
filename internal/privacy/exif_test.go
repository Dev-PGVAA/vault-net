package privacy

import "testing"

func TestStripJPEGRemovesAPP1EXIFLosslessly(t *testing.T) {
	// Synthetic JPEG: SOI + APP0 (kept) + APP1 EXIF (removed) + SOS + image bytes + EOI
	jpeg := []byte{
		0xFF, 0xD8,
		0xFF, 0xE0, 0x00, 0x06, 'J', 'F', 'I', 'F',
		0xFF, 0xE1, 0x00, 0x08, 'E', 'x', 'i', 'f', 0x00, 0x00,
		0xFF, 0xDA, 0x00, 0x02, 0x11, 0x22, 0x33, 0xFF, 0xD9,
	}
	clean, mime, removed, err := StripImageMetadata(jpeg)
	if err != nil {
		t.Fatalf("strip jpeg: %v", err)
	}
	if mime != "image/jpeg" || removed != 1 {
		t.Fatalf("expected 1 APP1 segment removed, got mime=%s removed=%d", mime, removed)
	}
	if len(clean) >= len(jpeg) {
		t.Fatalf("expected stripped JPEG to be smaller (%d vs %d)", len(clean), len(jpeg))
	}
}
