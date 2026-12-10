package ctap

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
)

// CTAP1 / FIDO U2F APDU instruction bytes (FIDO U2F Raw Message Formats §4).
const (
	u2fInsRegister     byte = 0x01
	u2fInsAuthenticate byte = 0x02
	u2fInsVersion      byte = 0x03

	// U2F Authenticate control bytes (P1).
	U2FControlCheckOnly     byte = 0x07
	U2FControlEnforceUP     byte = 0x03
	U2FControlDontEnforceUP byte = 0x08

	// Common U2F ISO 7816-4 status words.
	U2FSWNoError            uint16 = 0x9000
	U2FSWConditionsNotMet   uint16 = 0x6985 // test of user presence required
	U2FSWWrongData          uint16 = 0x6A80 // invalid key handle
)

var (
	// ErrU2FUserPresenceRequired is returned on SW=0x6985 during U2F Register/Authenticate.
	ErrU2FUserPresenceRequired = errors.New("ctap/u2f: user presence (touch) required (0x6985)")

	// ErrU2FWrongData is returned on SW=0x6A80 (invalid or unrecognized U2F key handle).
	ErrU2FWrongData = errors.New("ctap/u2f: invalid key handle (0x6A80)")
)

// U2FRegisterResponse holds the parsed response of a CTAP1 / U2F REGISTER command.
type U2FRegisterResponse struct {
	PublicKey       []byte            // 65-byte uncompressed NIST P-256 point (0x04 || X || Y)
	KeyHandle       []byte            // opaque authenticator key handle
	AttestationCert *x509.Certificate // attestation X.509 certificate
	Signature       []byte            // ASN.1 ECDSA signature
	Raw             []byte            // raw U2F registration response bytes
}

// U2FAuthResponse holds the parsed response of a CTAP1 / U2F AUTHENTICATE command.
type U2FAuthResponse struct {
	UserPresence byte   // bit 0 = user present
	Counter      uint32 // 32-bit big-endian signature counter
	Signature    []byte // ASN.1 ECDSA signature
	Raw          []byte
}

// U2FVersion queries the CTAP1/U2F protocol version string (typically "U2F_V2").
func (c *Client) U2FVersion(ctx context.Context) (string, error) {
	apdu := encodeExtendedAPDU(0x00, u2fInsVersion, 0x00, 0x00, nil)
	data, sw, err := c.tr.SendAPDU(ctx, apdu)
	if err != nil {
		return "", err
	}
	if sw != U2FSWNoError {
		return "", mapU2FSW("version", sw)
	}
	return string(data), nil
}

// U2FRegister performs CTAP1 / FIDO U2F registration (INS=0x01) with 32-byte
// challengeParam and 32-byte applicationParam (SHA-256 of appID).
func (c *Client) U2FRegister(ctx context.Context, challengeParam, applicationParam [32]byte) (*U2FRegisterResponse, error) {
	var body [64]byte
	copy(body[0:32], challengeParam[:])
	copy(body[32:64], applicationParam[:])

	apdu := encodeExtendedAPDU(0x00, u2fInsRegister, 0x03, 0x00, body[:])
	data, sw, err := c.tr.SendAPDU(ctx, apdu)
	if err != nil {
		return nil, err
	}
	if sw != U2FSWNoError {
		return nil, mapU2FSW("register", sw)
	}
	return parseU2FRegister(data)
}

// U2FAuthenticate performs CTAP1 / FIDO U2F authentication (INS=0x02).
func (c *Client) U2FAuthenticate(ctx context.Context, control byte, challengeParam, applicationParam [32]byte, keyHandle []byte) (*U2FAuthResponse, error) {
	if len(keyHandle) == 0 || len(keyHandle) > 255 {
		return nil, fmt.Errorf("ctap/u2f: key handle length %d out of range 1..255", len(keyHandle))
	}
	body := make([]byte, 65+len(keyHandle))
	copy(body[0:32], challengeParam[:])
	copy(body[32:64], applicationParam[:])
	body[64] = byte(len(keyHandle))
	copy(body[65:], keyHandle)

	apdu := encodeExtendedAPDU(0x00, u2fInsAuthenticate, control, 0x00, body)
	data, sw, err := c.tr.SendAPDU(ctx, apdu)
	if err != nil {
		return nil, err
	}
	if sw != U2FSWNoError {
		return nil, mapU2FSW("authenticate", sw)
	}
	if len(data) < 6 {
		return nil, fmt.Errorf("ctap/u2f: truncated authenticate response (%d bytes)", len(data))
	}
	return &U2FAuthResponse{
		UserPresence: data[0],
		Counter:      binary.BigEndian.Uint32(data[1:5]),
		Signature:    data[5:],
		Raw:          data,
	}, nil
}

func parseU2FRegister(data []byte) (*U2FRegisterResponse, error) {
	// Format: 0x05 | pubKey(65) | khLen(1) | keyHandle(khLen) | cert(ASN.1 DER) | sig(ASN.1 DER)
	if len(data) < 67 || data[0] != 0x05 {
		return nil, fmt.Errorf("ctap/u2f: invalid registration response header")
	}
	pub := data[1:66]
	khLen := int(data[66])
	if len(data) < 67+khLen+4 {
		return nil, fmt.Errorf("ctap/u2f: truncated registration response")
	}
	kh := data[67 : 67+khLen]
	rest := data[67+khLen:]

	certLen, err := derElementLength(rest)
	if err != nil || certLen > len(rest) {
		return nil, fmt.Errorf("ctap/u2f: malformed attestation certificate length")
	}
	cert, err := x509.ParseCertificate(rest[:certLen])
	if err != nil {
		return nil, fmt.Errorf("ctap/u2f: parse attestation certificate: %w", err)
	}
	return &U2FRegisterResponse{
		PublicKey:       pub,
		KeyHandle:       kh,
		AttestationCert: cert,
		Signature:       rest[certLen:],
		Raw:             data,
	}, nil
}

func derElementLength(b []byte) (int, error) {
	if len(b) < 2 || b[0] != 0x30 {
		return 0, errors.New("not a DER SEQUENCE")
	}
	if b[1]&0x80 == 0 {
		return 2 + int(b[1]), nil
	}
	n := int(b[1] & 0x7F)
	if n == 0 || n > 4 || len(b) < 2+n {
		return 0, errors.New("invalid DER length")
	}
	var length int
	for i := range n {
		length = (length << 8) | int(b[2+i])
	}
	return 2 + n + length, nil
}

func mapU2FSW(op string, sw uint16) error {
	switch sw {
	case U2FSWConditionsNotMet:
		return ErrU2FUserPresenceRequired
	case U2FSWWrongData:
		return ErrU2FWrongData
	default:
		return fmt.Errorf("ctap/u2f: %s failed with SW=0x%04X", op, sw)
	}
}
