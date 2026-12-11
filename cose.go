package ctap

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

// COSE key types (RFC 9052 / RFC 9964 / IANA COSE Key Types).
const (
	COSEKeyTypeOKP = 1
	COSEKeyTypeEC2 = 2
	COSEKeyTypeRSA = 3
	COSEKeyTypeAKP = 7 // Algorithm Key Pair (RFC 9964, e.g. ML-DSA)
)

// COSE elliptic curves (RFC 9053 / IANA COSE Elliptic Curves).
const (
	COSECurveP256    = 1
	COSECurveP384    = 2
	COSECurveP521    = 3
	COSECurveEd25519 = 6
)

// COSE signature algorithm identifiers (RFC 9053, RFC 9864, RFC 9964).
const (
	// Classical RFC 9053 algorithms.
	COSEAlgES256 = -7
	COSEAlgEdDSA = -8
	COSEAlgES384 = -35
	COSEAlgES512 = -36
	COSEAlgPS256 = -37
	COSEAlgPS384 = -38
	COSEAlgPS512 = -39
	COSEAlgRS256 = -257
	COSEAlgRS384 = -258
	COSEAlgRS512 = -259

	// Fully-specified RFC 9864 algorithms (CTAP 2.3 Server Requirements).
	COSEAlgESP256  = -9
	COSEAlgEd25519 = -19
	COSEAlgESP384  = -51
	COSEAlgESP512  = -52
	COSEAlgEd448   = -53

	// Post-quantum FIPS 204 ML-DSA algorithms (RFC 9964 / CTAP 2.3 Server Requirements).
	COSEAlgMLDSA44 = -48
	COSEAlgMLDSA65 = -49
	COSEAlgMLDSA87 = -50
)

// COSEKey holds a decoded CTAP2/WebAuthn COSE_Key public key (RFC 9052 / RFC 9964).
type COSEKey struct {
	Raw       []byte `json:"raw,omitempty"`
	KeyType   int    `json:"kty"`
	Algorithm int    `json:"alg"`
	Curve     int    `json:"crv,omitempty"`
	X         []byte `json:"x,omitempty"`
	Y         []byte `json:"y,omitempty"`
	N         []byte `json:"n,omitempty"`
	E         []byte `json:"e,omitempty"`
	Pub       []byte `json:"pub,omitempty"` // AKP (kty=7) public key bytes (label -1)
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
	case COSEKeyTypeAKP:
		k.Pub, _ = m[-1].([]byte)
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

// COSEAlgName returns a human-readable name for a COSE algorithm identifier.
func COSEAlgName(alg int) string {
	switch alg {
	case COSEAlgES256:
		return "ES256"
	case COSEAlgEdDSA:
		return "EdDSA"
	case COSEAlgESP256:
		return "ESP256"
	case COSEAlgEd25519:
		return "Ed25519"
	case COSEAlgES384:
		return "ES384"
	case COSEAlgES512:
		return "ES512"
	case COSEAlgESP384:
		return "ESP384"
	case COSEAlgESP512:
		return "ESP512"
	case COSEAlgEd448:
		return "Ed448"
	case COSEAlgMLDSA44:
		return "ML-DSA-44"
	case COSEAlgMLDSA65:
		return "ML-DSA-65"
	case COSEAlgMLDSA87:
		return "ML-DSA-87"
	case COSEAlgRS256:
		return "RS256"
	case COSEAlgRS384:
		return "RS384"
	case COSEAlgRS512:
		return "RS512"
	case COSEAlgPS256:
		return "PS256"
	case COSEAlgPS384:
		return "PS384"
	case COSEAlgPS512:
		return "PS512"
	default:
		return strconv.Itoa(alg)
	}
}

// ParseCOSEAlg parses a human-readable COSE algorithm name (such as "es256",
// "eddsa", "mldsa65", "ml-dsa-65", "esp256", "ed25519") or integer COSE ID.
func ParseCOSEAlg(name string) (int, error) {
	s := strings.ToLower(strings.TrimSpace(name))
	switch s {
	case "es256":
		return COSEAlgES256, nil
	case "eddsa":
		return COSEAlgEdDSA, nil
	case "esp256":
		return COSEAlgESP256, nil
	case "ed25519":
		return COSEAlgEd25519, nil
	case "es384":
		return COSEAlgES384, nil
	case "es512":
		return COSEAlgES512, nil
	case "esp384":
		return COSEAlgESP384, nil
	case "esp512":
		return COSEAlgESP512, nil
	case "ed448":
		return COSEAlgEd448, nil
	case "mldsa44", "ml-dsa-44":
		return COSEAlgMLDSA44, nil
	case "mldsa65", "ml-dsa-65":
		return COSEAlgMLDSA65, nil
	case "mldsa87", "ml-dsa-87":
		return COSEAlgMLDSA87, nil
	case "rs256":
		return COSEAlgRS256, nil
	case "rs384":
		return COSEAlgRS384, nil
	case "rs512":
		return COSEAlgRS512, nil
	case "ps256":
		return COSEAlgPS256, nil
	case "ps384":
		return COSEAlgPS384, nil
	case "ps512":
		return COSEAlgPS512, nil
	}
	if n, err := strconv.Atoi(s); err == nil && n != 0 {
		return n, nil
	}
	return 0, fmt.Errorf("ctap: unsupported COSE algorithm %q", name)
}

// AlgorithmName returns a human-readable name for the COSE algorithm ID.
func (k *COSEKey) AlgorithmName() string {
	return COSEAlgName(k.Algorithm)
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
	case COSEKeyTypeAKP:
		return fmt.Sprintf("AKP (%s)", COSEAlgName(k.Algorithm))
	default:
		return fmt.Sprintf("kty=%d", k.KeyType)
	}
}

// CryptoPublicKey converts k to a Go standard-library [crypto.PublicKey]
// (ed25519.PublicKey, *ecdsa.PublicKey, *rsa.PublicKey, or *mldsa.PublicKey).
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
	case COSEKeyTypeAKP:
		var params mldsa.Parameters
		switch k.Algorithm {
		case COSEAlgMLDSA44:
			params = mldsa.MLDSA44()
		case COSEAlgMLDSA65:
			params = mldsa.MLDSA65()
		case COSEAlgMLDSA87:
			params = mldsa.MLDSA87()
		default:
			return nil, fmt.Errorf("ctap: unsupported AKP algorithm %d", k.Algorithm)
		}
		return mldsa.NewPublicKey(params, k.Pub)
	default:
		return nil, fmt.Errorf("ctap: unsupported COSE key type %d", k.KeyType)
	}
}

// Verify verifies a WebAuthn / CTAP2 signature over message (typically
// authData || clientDataHash) using k's public key and COSE algorithm.
func (k *COSEKey) Verify(message, signature []byte) error {
	pub, err := k.CryptoPublicKey()
	if err != nil {
		return err
	}
	return verifyWithPublicKey(k.Algorithm, pub, message, signature)
}

func verifyWithPublicKey(alg int, pub crypto.PublicKey, message, signature []byte) error {
	switch p := pub.(type) {
	case ed25519.PublicKey:
		if alg != 0 && alg != COSEAlgEdDSA && alg != COSEAlgEd25519 {
			return fmt.Errorf("ctap: incompatible Ed25519 COSE algorithm %d", alg)
		}
		if !ed25519.Verify(p, message, signature) {
			return errors.New("ctap: invalid Ed25519 signature")
		}
		return nil
	case *ecdsa.PublicKey:
		var digest []byte
		switch alg {
		case COSEAlgES256, COSEAlgESP256:
			h := sha256.Sum256(message)
			digest = h[:]
		case COSEAlgES384, COSEAlgESP384:
			h := sha512.Sum384(message)
			digest = h[:]
		case COSEAlgES512, COSEAlgESP512:
			h := sha512.Sum512(message)
			digest = h[:]
		case 0:
			switch p.Curve {
			case elliptic.P384():
				h := sha512.Sum384(message)
				digest = h[:]
			case elliptic.P521():
				h := sha512.Sum512(message)
				digest = h[:]
			default:
				h := sha256.Sum256(message)
				digest = h[:]
			}
		default:
			return fmt.Errorf("ctap: unsupported ECDSA algorithm %d", alg)
		}
		if !ecdsa.VerifyASN1(p, digest, signature) {
			return errors.New("ctap: invalid ECDSA signature")
		}
		return nil
	case *rsa.PublicKey:
		switch alg {
		case COSEAlgRS256, 0:
			h := sha256.Sum256(message)
			return rsa.VerifyPKCS1v15(p, crypto.SHA256, h[:], signature)
		case COSEAlgRS384:
			h := sha512.Sum384(message)
			return rsa.VerifyPKCS1v15(p, crypto.SHA384, h[:], signature)
		case COSEAlgRS512:
			h := sha512.Sum512(message)
			return rsa.VerifyPKCS1v15(p, crypto.SHA512, h[:], signature)
		case COSEAlgPS256:
			h := sha256.Sum256(message)
			return rsa.VerifyPSS(p, crypto.SHA256, h[:], signature, nil)
		case COSEAlgPS384:
			h := sha512.Sum384(message)
			return rsa.VerifyPSS(p, crypto.SHA384, h[:], signature, nil)
		case COSEAlgPS512:
			h := sha512.Sum512(message)
			return rsa.VerifyPSS(p, crypto.SHA512, h[:], signature, nil)
		default:
			return fmt.Errorf("ctap: unsupported RSA algorithm %d", alg)
		}
	case *mldsa.PublicKey:
		switch alg {
		case 0, COSEAlgMLDSA44, COSEAlgMLDSA65, COSEAlgMLDSA87:
		default:
			return fmt.Errorf("ctap: unsupported ML-DSA COSE algorithm %d", alg)
		}
		// RFC 9964 §2: ML-DSA in COSE/WebAuthn uses empty context string.
		return mldsa.Verify(p, message, signature, nil)
	default:
		return fmt.Errorf("ctap: unsupported public key type %T", pub)
	}
}
