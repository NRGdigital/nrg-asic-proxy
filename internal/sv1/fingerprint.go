package sv1

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// MaxLineBytes bounds Stratum V1 JSON-RPC lines to prevent unbounded allocations.
const MaxLineBytes = 4 << 20 // 4 MiB

// ReadLineBounded reads one LF-terminated line (trimming trailing CR/LF) up to maxBytes.
func ReadLineBounded(r *bufio.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxLineBytes
	}
	var line []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(line)+len(frag) > maxBytes {
				return nil, errors.New("stratum line exceeds max size")
			}
			line = append(line, frag...)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			break
		}
		return nil, err
	}
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	return line, nil
}

// Fingerprint parses a Stratum mining.subscribe user-agent string into best-effort
// vendor, model, and firmware family/string values.
type Fingerprint struct {
	Vendor         string
	Model          string
	FirmwareFamily string
	FirmwareString string
}

// ParseUserAgent identifies ASIC vendor, model, and firmware family from userAgent.
func ParseUserAgent(userAgent string) Fingerprint {
	ua := strings.TrimSpace(userAgent)
	low := strings.ToLower(ua)
	fp := Fingerprint{
		Vendor:         "unknown",
		Model:          "unknown",
		FirmwareFamily: "unknown",
		FirmwareString: ua,
	}
	if ua == "" {
		return fp
	}

	// Firmware detection (matches docs/API_CONTRACT.md 8-value enum).
	switch {
	case strings.Contains(low, "bosminer") || strings.Contains(low, "braiins"):
		fp.FirmwareFamily = "braiins_os"
	case strings.Contains(low, "vnish"):
		fp.FirmwareFamily = "vnish"
	case strings.Contains(low, "luxos") || strings.Contains(low, "luxminer"):
		fp.FirmwareFamily = "luxos"
	case strings.Contains(low, "axeos") || strings.Contains(low, "esp-miner") || strings.Contains(low, "bitaxe"):
		fp.FirmwareFamily = "bitaxe_axeos"
	case strings.Contains(low, "avalon") || strings.Contains(low, "canaan"):
		fp.FirmwareFamily = "avalon_stock"
	case strings.Contains(low, "btminer") || strings.Contains(low, "whatsminer") || strings.Contains(low, "microbt"):
		fp.FirmwareFamily = "whatsminer_stock"
	case strings.Contains(low, "bmminer") || strings.Contains(low, "antminer"):
		fp.FirmwareFamily = "bitmain_stock"
	}

	// Vendor & model detection.
	switch {
	case strings.Contains(low, "bitaxe") || strings.Contains(low, "axeos") || strings.Contains(low, "esp-miner"):
		fp.Vendor = "bitaxe"
		switch {
		case strings.Contains(low, "gamma"):
			fp.Model = "Bitaxe Gamma"
		case strings.Contains(low, "supra"):
			fp.Model = "Bitaxe Supra"
		case strings.Contains(low, "ultra"):
			fp.Model = "Bitaxe Ultra"
		case strings.Contains(low, "hex"):
			fp.Model = "Bitaxe Hex"
		default:
			fp.Model = "Bitaxe"
		}
	case strings.Contains(low, "avalon") || strings.Contains(low, "canaan"):
		fp.Vendor = "canaan"
		switch {
		case strings.Contains(low, "nano3s") || strings.Contains(low, "nano 3s"):
			fp.Model = "Canaan Avalon Nano 3S"
		case strings.Contains(low, "nano3") || strings.Contains(low, "nano 3"):
			fp.Model = "Canaan Avalon Nano 3"
		case strings.Contains(low, "avalonq") || strings.Contains(low, "avalon q") || strings.Contains(low, "avalon-q"):
			fp.Model = "Canaan Avalon Q"
		case strings.Contains(low, "a16"):
			fp.Model = "Canaan Avalon A16 XP"
		case strings.Contains(low, "1566ha"):
			fp.Model = "Canaan Avalon A1566HA"
		case strings.Contains(low, "a15"):
			fp.Model = "Canaan Avalon A15"
		case strings.Contains(low, "1466"):
			fp.Model = "Canaan Avalon A1466"
		case strings.Contains(low, "1366"):
			fp.Model = "Canaan Avalon A1366"
		case strings.Contains(low, "1246"):
			fp.Model = "Canaan Avalon A1246"
		default:
			fp.Model = "Canaan Avalon"
		}
	case strings.Contains(low, "whatsminer") || strings.Contains(low, "btminer") || strings.Contains(low, "microbt"):
		fp.Vendor = "microbt"
		for _, tok := range []string{"m79s", "m66s", "m63s", "m60s", "m60", "m56s", "m53s", "m50s", "m50", "m30s++", "m30s+", "m30s"} {
			if strings.Contains(low, tok) {
				fp.Model = "Whatsminer " + strings.ToUpper(tok)
				break
			}
		}
		if fp.Model == "unknown" {
			fp.Model = "Whatsminer"
		}
	case strings.Contains(low, "antminer") || strings.Contains(low, "bmminer") || strings.Contains(low, "s23") || strings.Contains(low, "s21") || strings.Contains(low, "s19"):
		fp.Vendor = "bitmain"
		for _, tok := range []string{
			"s23 hyd", "s23", "s21 xp", "s21 pro", "s21 hyd", "s21+", "s21",
			"s19k pro", "s19j pro+", "s19j pro", "s19 xp", "s19 pro", "s19",
		} {
			if strings.Contains(low, tok) {
				fp.Model = "Antminer " + titleToken(tok)
				break
			}
		}
		if fp.Model == "unknown" {
			fp.Model = "Antminer"
		}
	}

	return fp
}

func titleToken(s string) string {
	parts := strings.Fields(s)
	for i, p := range parts {
		parts[i] = strings.ToUpper(p)
	}
	return strings.Join(parts, " ")
}
