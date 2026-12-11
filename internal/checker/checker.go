// Package checker inspects certificate dates without network or trust-store access.
package checker

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

const MaxWarningDays = 36500

// Certificate contains public certificate metadata only.
type Certificate struct {
	Block         int       `json:"block"`
	Subject       string    `json:"subject"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	DaysRemaining float64   `json:"days_remaining"`
	Status        string    `json:"status"`
}

type Bundle struct {
	Certificates  []Certificate `json:"certificates"`
	IgnoredBlocks int           `json:"ignored_blocks"`
}

func ValidateDays(days int) error {
	if days < 0 || days > MaxWarningDays {
		return fmt.Errorf("days must be between 0 and %d", MaxWarningDays)
	}
	return nil
}

// Inspect reads strict PEM framing and X.509 certificate dates. Noncertificate
// blocks are counted but never interpreted or included in reports.
// A partial Bundle is returned along with an error if a later block is invalid.
func Inspect(data []byte, now time.Time, days int) (Bundle, error) {
	result := Bundle{Certificates: []Certificate{}}
	if err := ValidateDays(days); err != nil {
		return result, err
	}
	now = now.UTC()
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	remaining := bytes.TrimSpace(data)
	blockNumber := 0
	for len(remaining) > 0 {
		blockNumber++
		block, rest, err := decodeBlock(remaining)
		if err != nil {
			return result, fmt.Errorf("invalid PEM framing or encoding at block %d", blockNumber)
		}
		remaining = bytes.TrimSpace(rest)
		if block.Type != "CERTIFICATE" {
			result.IgnoredBlocks++
			continue
		}
		if len(block.Headers) != 0 {
			return result, fmt.Errorf("unsupported certificate PEM headers at block %d", blockNumber)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return result, fmt.Errorf("invalid X.509 certificate at block %d", blockNumber)
		}
		status := "valid"
		switch {
		case !certificate.NotAfter.After(now):
			status = "expired"
		case certificate.NotBefore.After(now):
			status = "not-yet-valid"
		case !certificate.NotAfter.After(now.Add(time.Duration(days) * 24 * time.Hour)):
			status = "expiring"
		}
		result.Certificates = append(result.Certificates, Certificate{
			Block:         blockNumber,
			Subject:       certificate.Subject.String(),
			NotBefore:     certificate.NotBefore.UTC(),
			NotAfter:      certificate.NotAfter.UTC(),
			DaysRemaining: float64(certificate.NotAfter.UnixMilli()-now.UnixMilli()) / 86400000,
			Status:        status,
		})
	}
	if len(result.Certificates) == 0 {
		return result, errors.New("no X.509 CERTIFICATE blocks found")
	}
	return result, nil
}

// encoding/pem.Decode can skip malformed leading blocks. Frame the first block
// ourselves so corrupt data before a later valid certificate cannot pass silently.
func decodeBlock(data []byte) (*pem.Block, []byte, error) {
	firstEnd := bytes.IndexByte(data, '\n')
	if firstEnd < 0 {
		return nil, nil, errors.New("missing PEM begin line")
	}
	first := bytes.TrimSuffix(data[:firstEnd], []byte{'\r'})
	prefix, suffix := []byte("-----BEGIN "), []byte("-----")
	if !bytes.HasPrefix(first, prefix) || !bytes.HasSuffix(first, suffix) {
		return nil, nil, errors.New("invalid PEM begin line")
	}
	label := first[len(prefix) : len(first)-len(suffix)]
	if len(label) == 0 {
		return nil, nil, errors.New("empty PEM label")
	}
	endLine := append(append([]byte("-----END "), label...), suffix...)
	position := firstEnd + 1
	for position < len(data) {
		lineEnd := bytes.IndexByte(data[position:], '\n')
		end := len(data)
		if lineEnd >= 0 {
			end = position + lineEnd
		}
		line := bytes.TrimSuffix(data[position:end], []byte{'\r'})
		if bytes.HasPrefix(line, prefix) {
			return nil, nil, errors.New("nested PEM begin line")
		}
		if bytes.Equal(line, endLine) {
			decodeEnd := end
			if lineEnd >= 0 {
				decodeEnd++
			}
			block, trailing := pem.Decode(data[:decodeEnd])
			if block == nil || len(bytes.TrimSpace(trailing)) != 0 {
				return nil, nil, errors.New("invalid PEM block")
			}
			return block, data[decodeEnd:], nil
		}
		if lineEnd < 0 {
			break
		}
		position = end + 1
	}
	return nil, nil, errors.New("missing PEM end line")
}
