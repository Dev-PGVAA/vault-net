package privacy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
)

// StripImageMetadata losslessly removes EXIF, GPS, XMP, and comment metadata segments from JPEG and PNG images
// without re-encoding pixel data (zero quality loss, zero anti-fraud compression artifacts).
func StripImageMetadata(raw []byte) ([]byte, string, int, error) {
	if len(raw) < 12 {
		return nil, "", 0, errors.New("file too small to be a valid image")
	}

	// JPEG: FF D8 ...
	if raw[0] == 0xFF && raw[1] == 0xD8 {
		out, removed, err := stripJPEG(raw)
		return out, "image/jpeg", removed, err
	}

	// PNG: 89 50 4E 47 0D 0A 1A 0A
	pngSig := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}
	if bytes.HasPrefix(raw, pngSig) {
		out, removed, err := stripPNG(raw)
		return out, "image/png", removed, err
	}

	return nil, "", 0, errors.New("unsupported image format (supported: JPEG, PNG)")
}

func stripJPEG(raw []byte) ([]byte, int, error) {
	var out bytes.Buffer
	out.Write([]byte{0xFF, 0xD8})
	i := 2
	removed := 0

	for i+1 < len(raw) {
		if raw[i] != 0xFF {
			return nil, 0, errors.New("malformed JPEG marker stream")
		}
		// Skip fill 0xFF bytes
		for i < len(raw) && raw[i] == 0xFF {
			i++
		}
		if i >= len(raw) {
			break
		}
		marker := raw[i]
		i++

		// SOS (Start of Scan 0xDA) or EOI (0xD9): copy rest of entropy-coded image stream verbatim!
		if marker == 0xDA {
			out.Write([]byte{0xFF, marker})
			out.Write(raw[i:])
			return out.Bytes(), removed, nil
		}
		if marker == 0xD9 {
			out.Write([]byte{0xFF, 0xD9})
			return out.Bytes(), removed, nil
		}
		// Standalone markers without length
		if marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7) {
			out.Write([]byte{0xFF, marker})
			continue
		}

		if i+2 > len(raw) {
			return nil, 0, errors.New("truncated JPEG segment length")
		}
		segLen := int(binary.BigEndian.Uint16(raw[i : i+2]))
		if segLen < 2 || i+segLen > len(raw) {
			return nil, 0, errors.New("invalid JPEG segment length")
		}

		// Strip APP1..APP15 (0xE1..0xEF: EXIF, GPS, XMP, Adobe, ICC profiles if APP1/APP13) and COM (0xFE)
		// Keep APP0 (0xE0 JFIF) so basic viewers recognize pixel aspect/density.
		if (marker >= 0xE1 && marker <= 0xEF) || marker == 0xFE {
			removed++
		} else {
			out.Write([]byte{0xFF, marker})
			out.Write(raw[i : i+segLen])
		}
		i += segLen
	}
	return out.Bytes(), removed, nil
}

func stripPNG(raw []byte) ([]byte, int, error) {
	var out bytes.Buffer
	out.Write(raw[:8])
	i := 8
	removed := 0

	for i+12 <= len(raw) {
		length := int(binary.BigEndian.Uint32(raw[i : i+4]))
		if length < 0 || i+12+length > len(raw) {
			return nil, 0, errors.New("invalid PNG chunk length")
		}
		chunkType := string(raw[i+4 : i+8])
		chunkData := raw[i+8 : i+8+length]

		switch chunkType {
		case "eXIf", "tEXt", "iTXt", "zTXt", "tIME":
			removed++
		default:
			var lenBuf [4]byte
			binary.BigEndian.PutUint32(lenBuf[:], uint32(length))
			out.Write(lenBuf[:])
			out.WriteString(chunkType)
			out.Write(chunkData)
			crc := crc32.NewIEEE()
			crc.Write([]byte(chunkType))
			crc.Write(chunkData)
			var crcBuf [4]byte
			binary.BigEndian.PutUint32(crcBuf[:], crc.Sum32())
			out.Write(crcBuf[:])
		}
		i += 12 + length
		if chunkType == "IEND" {
			break
		}
	}
	return out.Bytes(), removed, nil
}
