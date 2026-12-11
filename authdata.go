package ctap

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// Authenticator data flag bits (WebAuthn §6.1 / CTAP 2.3).
const (
	FlagUP byte = 0x01 // User Present
	FlagUV byte = 0x04 // User Verified
	FlagBE byte = 0x08 // Backup Eligibility
	FlagBS byte = 0x10 // Backup State
	FlagAT byte = 0x40 // Attested Credential Data included
	FlagED byte = 0x80 // Extension Data included
)

// AuthData holds the decoded fields of a WebAuthn / CTAP2 authenticatorData
// byte string.
type AuthData struct {
	RPIDHash            [32]byte
	Flags               byte
	SignCount           uint32
	AAGUID              []byte
	CredentialID        []byte
	CredentialPublicKey *COSEKey
	Extensions          map[string]any
}

// ParseAuthData decodes raw WebAuthn / CTAP2 authenticatorData, including
// optional attested credential data (when [FlagAT] is set) and CBOR extension
// outputs (when [FlagED] is set).
func ParseAuthData(raw []byte) (*AuthData, error) {
	if len(raw) < 37 {
		return nil, fmt.Errorf("ctap: authData too short (%d bytes)", len(raw))
	}
	ad := &AuthData{
		Flags:     raw[32],
		SignCount: binary.BigEndian.Uint32(raw[33:37]),
	}
	copy(ad.RPIDHash[:], raw[:32])
	rest := raw[37:]

	if ad.Flags&FlagAT != 0 {
		if len(rest) < 18 {
			return nil, errors.New("ctap: truncated attestedCredentialData")
		}
		ad.AAGUID = bytes.Clone(rest[:16])
		credLen := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if len(rest) < credLen {
			return nil, errors.New("ctap: truncated credentialId in authData")
		}
		ad.CredentialID = bytes.Clone(rest[:credLen])
		rest = rest[credLen:]

		// Decode the COSE public key if present (some minimal/test authenticators
		// omit it, while real authenticators always include a CBOR map).
		if len(rest) > 0 {
			dec := cbor.NewDecoder(bytes.NewReader(rest))
			var rawKey cbor.RawMessage
			if err := dec.Decode(&rawKey); err != nil {
				return nil, fmt.Errorf("ctap: decode credentialPublicKey: %w", err)
			}
			if pk, err := ParseCOSEKey(rawKey); err == nil {
				ad.CredentialPublicKey = pk
			}
			rest = rest[dec.NumBytesRead():]
		}
	}

	if ad.Flags&FlagED != 0 && len(rest) > 0 {
		var ext map[string]any
		if err := cbor.Unmarshal(rest, &ext); err != nil {
			return nil, fmt.Errorf("ctap: decode authData extensions: %w", err)
		}
		ad.Extensions = ext
	}
	return ad, nil
}

// HMACSecretInput configures the CTAP2 hmac-secret (GetAssertion §12.7) or
// CTAP 2.2/2.3 hmac-secret-mc (MakeCredential §12.8) PRF extension.
// Salt1 must be 32 bytes; Salt2 is optional and must be 32 bytes if provided.
type HMACSecretInput struct {
	Salt1 []byte
	Salt2 []byte
}

// HMACSecretOutput holds the decrypted 32-byte PRF output(s) returned by the
// hmac-secret or hmac-secret-mc extension. Call Clear when done.
type HMACSecretOutput struct {
	Output1 []byte `json:"output1"`
	Output2 []byte `json:"output2,omitempty"`
}

// Clear zeroes the derived PRF secret material in memory.
func (o *HMACSecretOutput) Clear() {
	if o == nil {
		return
	}
	clear(o.Output1)
	clear(o.Output2)
}

func (c *Client) prepareHMACSecret(ctx context.Context, in *HMACSecretInput) (*pinSession, map[int]any, error) {
	if len(in.Salt1) != 32 {
		return nil, nil, errors.New("ctap: hmac-secret Salt1 must be 32 bytes")
	}
	if len(in.Salt2) != 0 && len(in.Salt2) != 32 {
		return nil, nil, errors.New("ctap: hmac-secret Salt2 must be 32 bytes")
	}
	sess, err := c.establishPINChannel(ctx)
	if err != nil {
		return nil, nil, err
	}
	salts := make([]byte, len(in.Salt1)+len(in.Salt2))
	copy(salts, in.Salt1)
	copy(salts[len(in.Salt1):], in.Salt2)
	defer clear(salts)

	saltEnc, err := sess.encrypt(salts)
	if err != nil {
		sess.clear()
		return nil, nil, err
	}
	param := map[int]any{
		1: sess.platformCOSE,
		2: saltEnc,
		3: sess.authenticate(saltEnc),
		4: sess.protocol,
	}
	return sess, param, nil
}

func extractHMACSecret(authData []byte, sess *pinSession, extKeys ...string) (*HMACSecretOutput, error) {
	ad, err := ParseAuthData(authData)
	if err != nil {
		return nil, err
	}
	if ad.Extensions == nil {
		return nil, nil
	}
	var enc []byte
	for _, k := range extKeys {
		if v, ok := ad.Extensions[k].([]byte); ok && len(v) > 0 {
			enc = v
			break
		}
	}
	if len(enc) == 0 {
		return nil, nil
	}
	plain, err := sess.decrypt(enc)
	if err != nil {
		return nil, fmt.Errorf("ctap: decrypt hmac-secret output: %w", err)
	}
	switch len(plain) {
	case 32:
		return &HMACSecretOutput{Output1: plain}, nil
	case 64:
		return &HMACSecretOutput{
			Output1: bytes.Clone(plain[:32]),
			Output2: bytes.Clone(plain[32:64]),
		}, nil
	default:
		clear(plain)
		return nil, fmt.Errorf("ctap: unexpected hmac-secret output length %d", len(plain))
	}
}
