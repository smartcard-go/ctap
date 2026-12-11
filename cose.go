package ctap

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/fxamacker/cbor/v2"
)

// COSE key types (RFC 9052 / IANA COSE Key Types).
const (
	COSEKeyTypeOKP = 1
	COSEKeyTypeEC2 = 2
	COSEKeyTypeRSA = 3
)

// COSE elliptic curves (RFC 9053 / IANA COSE Elliptic Curves).
const (
	COSECurveP256    = 1
	COSECurveP384    = 2
	COSECurveP521    = 3
	COSECurveEd25519 = 6
)

// COSEKey holds a decoded CTAP2/WebAuthn COSE_Key public key (RFC 9052).
type COSEKey struct {
	Raw       []byte `json:"raw,omitempty"`
	KeyType   int    `json:"kty"`
	Algorithm int    `json:"alg"`
	Curve     int    `json:"crv,omitempty"`
	X         []byte `json:"x,omitempty"`
	Y         []byte `json:"y,omitempty"`
	N         []byte `json:"n,omitempty"`
	E         []byte `json:"e,omitempty"`
}

// ParseCOSEKey decodes a CBOR-encoded COSE_Key map.
func ParseCOSEKey(raw []byte) (*COSEKey, error) {
	if len(raw) == 0 {
		return nil, errors.New("ctap: empty COSE_Key")
	}
	var m map[int]any
	if err := cbor.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("ctap: decode COSE_Key: %w", err)
	}
	k := &COSEKey{
		Raw:       append([]byte(nil), raw...),
		KeyType:   coseInt(m[1]),
		Algorithm: coseInt(m[3]),
	}
	switch k.KeyType {
	case COSEKeyTypeOKP:
		k.Curve = coseInt(m[-1])
		k.X, _ = m[-2].([]byte)
	case COSEKeyTypeEC2:
		k.Curve = coseInt(m[-1])
		k.X, _ = m[-2].([]byte)
		k.Y, _ = m[-3].([]byte)
	case COSEKeyTypeRSA:
		k.N, _ = m[-1].([]byte)
		k.E, _ = m[-2].([]byte)
	}
	return k, nil
}

func coseInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case uint64:
		return int(n)
	default:
		return 0
	}
}

// AlgorithmName returns a human-readable name for the COSE algorithm ID.
func (k *COSEKey) AlgorithmName() string {
	switch k.Algorithm {
	case -7:
		return "ES256"
	case -8:
		return "EdDSA"
	case -35:
		return "ES384"
	case -36:
		return "ES512"
	case -257:
		return "RS256"
	case -258:
		return "RS384"
	case -259:
		return "RS512"
	case -37:
		return "PS256"
	case -38:
		return "PS384"
	case -39:
		return "PS512"
	default:
		return strconv.Itoa(k.Algorithm)
	}
}

// KeyTypeName returns a human-readable key type and curve/size description.
func (k *COSEKey) KeyTypeName() string {
	switch k.KeyType {
	case COSEKeyTypeOKP:
		if k.Curve == COSECurveEd25519 {
			return "OKP (Ed25519)"
		}
		return fmt.Sprintf("OKP (curve %d)", k.Curve)
	case COSEKeyTypeEC2:
		switch k.Curve {
		case COSECurveP256:
			return "EC2 (P-256)"
		case COSECurveP384:
			return "EC2 (P-384)"
		case COSECurveP521:
			return "EC2 (P-521)"
		default:
			return fmt.Sprintf("EC2 (curve %d)", k.Curve)
		}
	case COSEKeyTypeRSA:
		if len(k.N) > 0 {
			return fmt.Sprintf("RSA-%d", len(k.N)*8)
		}
		return "RSA"
	default:
		return fmt.Sprintf("kty=%d", k.KeyType)
	}
}

// CryptoPublicKey converts k to a Go standard-library [crypto.PublicKey]
// (ed25519.PublicKey, *ecdsa.PublicKey, or *rsa.PublicKey).
func (k *COSEKey) CryptoPublicKey() (crypto.PublicKey, error) {
	switch k.KeyType {
	case COSEKeyTypeOKP:
		if k.Curve != COSECurveEd25519 || len(k.X) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("ctap: unsupported OKP curve %d (len %d)", k.Curve, len(k.X))
		}
		return ed25519.PublicKey(append([]byte(nil), k.X...)), nil
	case COSEKeyTypeEC2:
		var curve elliptic.Curve
		switch k.Curve {
		case COSECurveP256:
			curve = elliptic.P256()
		case COSECurveP384:
			curve = elliptic.P384()
		case COSECurveP521:
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("ctap: unsupported EC2 curve %d", k.Curve)
		}
		if len(k.X) == 0 || len(k.Y) == 0 {
			return nil, errors.New("ctap: incomplete EC2 coordinates")
		}
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(k.X),
			Y:     new(big.Int).SetBytes(k.Y),
		}, nil
	case COSEKeyTypeRSA:
		if len(k.N) == 0 || len(k.E) == 0 {
			return nil, errors.New("ctap: incomplete RSA public key")
		}
		e := new(big.Int).SetBytes(k.E)
		if !e.IsInt64() {
			return nil, errors.New("ctap: invalid RSA exponent")
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(k.N),
			E: int(e.Int64()),
		}, nil
	default:
		return nil, fmt.Errorf("ctap: unsupported COSE key type %d", k.KeyType)
	}
}
