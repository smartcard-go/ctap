package ctap

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
)

// oidFIDOAttestationAAGUID is the FIDO Alliance X.509 extension OID carrying the
// 16-byte AAGUID inside packed/fido-u2f attestation certificates (WebAuthn §8.2.1).
var oidFIDOAttestationAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

// AttestationResult summarizes a cryptographically verified [MakeCredentialResponse].
type AttestationResult struct {
	Format     string
	Type       string // "basic", "self", "none", or "compound"
	Certs      []*x509.Certificate
	AAGUID     []byte
	SubResults []AttestationResult
}

// VerifyAttestation parses resp.AuthData and cryptographically verifies the
// attestation statement(s) over resp.AuthData || clientDataHash for "none",
// "packed" (full x5c and self), "fido-u2f", and WebAuthn Level 3 "compound".
func VerifyAttestation(resp *MakeCredentialResponse, clientDataHash []byte) (*AttestationResult, error) {
	if resp == nil {
		return nil, errors.New("ctap: nil MakeCredentialResponse")
	}
	if len(clientDataHash) != 32 {
		return nil, errors.New("ctap: clientDataHash must be 32 bytes")
	}
	ad, err := ParseAuthData(resp.AuthData)
	if err != nil {
		return nil, err
	}
	if ad.Flags&FlagAT == 0 || ad.CredentialPublicKey == nil {
		return nil, errors.New("ctap: authData missing attested credential data")
	}
	signed := make([]byte, len(resp.AuthData)+len(clientDataHash))
	copy(signed, resp.AuthData)
	copy(signed[len(resp.AuthData):], clientDataHash)

	switch resp.Format {
	case "none":
		if len(resp.AttStmt) != 0 || len(resp.CompoundAttStmt) != 0 {
			return nil, errors.New("ctap: none attestation must have empty attStmt")
		}
		return &AttestationResult{
			Format: "none",
			Type:   "none",
			AAGUID: bytes.Clone(ad.AAGUID),
		}, nil

	case "packed":
		alg := coseInt(resp.AttStmt["alg"])
		sig, _ := resp.AttStmt["sig"].([]byte)
		if alg == 0 || len(sig) == 0 {
			return nil, errors.New("ctap: packed attStmt missing alg or sig")
		}
		certs, hasX5C, err := extractX5C(resp.AttStmt)
		if err != nil {
			return nil, err
		}
		if hasX5C {
			leaf := certs[0]
			if leaf.BasicConstraintsValid && leaf.IsCA {
				return nil, errors.New("ctap: packed attestation leaf certificate must not have BasicConstraints CA=true")
			}
			if err := verifyCertAAGUID(leaf, ad.AAGUID); err != nil {
				return nil, err
			}
			if err := verifyWithPublicKey(alg, leaf.PublicKey, signed, sig); err != nil {
				return nil, fmt.Errorf("ctap: packed x5c signature: %w", err)
			}
			return &AttestationResult{
				Format: "packed",
				Type:   "basic",
				Certs:  certs,
				AAGUID: bytes.Clone(ad.AAGUID),
			}, nil
		}
		if alg != ad.CredentialPublicKey.Algorithm {
			return nil, fmt.Errorf("ctap: packed self-attestation alg %d != credential alg %d", alg, ad.CredentialPublicKey.Algorithm)
		}
		if err := ad.CredentialPublicKey.Verify(signed, sig); err != nil {
			return nil, fmt.Errorf("ctap: packed self-attestation signature: %w", err)
		}
		return &AttestationResult{
			Format: "packed",
			Type:   "self",
			AAGUID: bytes.Clone(ad.AAGUID),
		}, nil

	case "fido-u2f":
		sig, _ := resp.AttStmt["sig"].([]byte)
		if len(sig) == 0 {
			return nil, errors.New("ctap: fido-u2f attStmt missing sig")
		}
		certs, hasX5C, err := extractX5C(resp.AttStmt)
		if err != nil {
			return nil, err
		}
		if !hasX5C || len(certs) == 0 {
			return nil, errors.New("ctap: fido-u2f attStmt missing x5c")
		}
		pk := ad.CredentialPublicKey
		if pk.KeyType != COSEKeyTypeEC2 || pk.Curve != COSECurveP256 || len(pk.X) != 32 || len(pk.Y) != 32 {
			return nil, errors.New("ctap: fido-u2f requires EC2 P-256 credential public key")
		}
		var u2fData bytes.Buffer
		u2fData.WriteByte(0x00)
		u2fData.Write(ad.RPIDHash[:])
		u2fData.Write(clientDataHash)
		u2fData.Write(ad.CredentialID)
		u2fData.WriteByte(0x04)
		u2fData.Write(pk.X)
		u2fData.Write(pk.Y)
		if err := verifyWithPublicKey(COSEAlgES256, certs[0].PublicKey, u2fData.Bytes(), sig); err != nil {
			return nil, fmt.Errorf("ctap: fido-u2f signature: %w", err)
		}
		return &AttestationResult{
			Format: "fido-u2f",
			Type:   "basic",
			Certs:  certs,
			AAGUID: bytes.Clone(ad.AAGUID),
		}, nil

	case "compound":
		if len(resp.CompoundAttStmt) < 2 {
			return nil, fmt.Errorf("ctap: compound attestation requires at least 2 sub-statements, got %d", len(resp.CompoundAttStmt))
		}
		out := &AttestationResult{
			Format:     "compound",
			Type:       "compound",
			AAGUID:     bytes.Clone(ad.AAGUID),
			SubResults: make([]AttestationResult, 0, len(resp.CompoundAttStmt)),
		}
		for i, sub := range resp.CompoundAttStmt {
			if sub.Format == "compound" || sub.Format == "none" {
				return nil, fmt.Errorf("ctap: invalid compound sub-statement format %q at index %d", sub.Format, i)
			}
			subRes, err := VerifyAttestation(&MakeCredentialResponse{
				Format:   sub.Format,
				AuthData: resp.AuthData,
				AttStmt:  sub.AttStmt,
			}, clientDataHash)
			if err != nil {
				return nil, fmt.Errorf("ctap: compound sub-statement %d (%s): %w", i, sub.Format, err)
			}
			out.SubResults = append(out.SubResults, *subRes)
			out.Certs = append(out.Certs, subRes.Certs...)
		}
		return out, nil

	default:
		return nil, fmt.Errorf("ctap: unsupported attestation format %q", resp.Format)
	}
}

// ExtractAttestationCerts extracts X.509 attestation certificates from resp's
// x5c field (across both regular and compound attestation statements).
func ExtractAttestationCerts(resp *MakeCredentialResponse) ([]*x509.Certificate, error) {
	if resp == nil {
		return nil, nil
	}
	if len(resp.CompoundAttStmt) > 0 {
		var all []*x509.Certificate
		for _, sub := range resp.CompoundAttStmt {
			certs, _, err := extractX5C(sub.AttStmt)
			if err != nil {
				return nil, err
			}
			all = append(all, certs...)
		}
		return all, nil
	}
	certs, _, err := extractX5C(resp.AttStmt)
	return certs, err
}

func extractX5C(stmt map[string]any) ([]*x509.Certificate, bool, error) {
	if stmt == nil {
		return nil, false, nil
	}
	rawX5C, ok := stmt["x5c"]
	if !ok || rawX5C == nil {
		return nil, false, nil
	}
	var derList [][]byte
	switch v := rawX5C.(type) {
	case [][]byte:
		derList = v
	case []any:
		derList = make([][]byte, 0, len(v))
		for _, item := range v {
			b, ok := item.([]byte)
			if !ok {
				return nil, true, errors.New("ctap: non-byte entry in x5c")
			}
			derList = append(derList, b)
		}
	default:
		return nil, true, errors.New("ctap: unexpected x5c type")
	}
	if len(derList) == 0 {
		return nil, true, errors.New("ctap: empty x5c array")
	}
	certs := make([]*x509.Certificate, 0, len(derList))
	for _, der := range derList {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, true, fmt.Errorf("ctap: parse attestation certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, true, nil
}

func verifyCertAAGUID(cert *x509.Certificate, aaguid []byte) error {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidFIDOAttestationAAGUID) {
			var certAAGUID []byte
			if _, err := asn1.Unmarshal(ext.Value, &certAAGUID); err != nil {
				return fmt.Errorf("ctap: decode certificate FIDO AAGUID extension: %w", err)
			}
			if !bytes.Equal(certAAGUID, aaguid) {
				return fmt.Errorf("ctap: certificate AAGUID %x != authData AAGUID %x", certAAGUID, aaguid)
			}
		}
	}
	return nil
}

// VerifyAssertion parses assertion.AuthData, optionally checks rpID against
// ad.RPIDHash (when rpID != ""), and cryptographically verifies assertion.Signature
// against pub over assertion.AuthData || clientDataHash.
func VerifyAssertion(assertion *Assertion, pub *COSEKey, rpID string, clientDataHash []byte) error {
	if assertion == nil {
		return errors.New("ctap: nil Assertion")
	}
	if pub == nil {
		return errors.New("ctap: nil public key")
	}
	cpk, err := pub.CryptoPublicKey()
	if err != nil {
		return err
	}
	return VerifyAssertionWithPublicKey(assertion, pub.Algorithm, cpk, rpID, clientDataHash)
}

// VerifyAssertionWithPublicKey verifies an [Assertion] against a Go standard
// library [crypto.PublicKey] (ed25519.PublicKey, *ecdsa.PublicKey, *rsa.PublicKey,
// or *mldsa.PublicKey). Pass alg=0 to infer the hash/signature algorithm from pub.
func VerifyAssertionWithPublicKey(assertion *Assertion, alg int, pub crypto.PublicKey, rpID string, clientDataHash []byte) error {
	if assertion == nil {
		return errors.New("ctap: nil Assertion")
	}
	if len(clientDataHash) != 32 {
		return errors.New("ctap: clientDataHash must be 32 bytes")
	}
	ad, err := ParseAuthData(assertion.AuthData)
	if err != nil {
		return err
	}
	if rpID != "" {
		want := sha256.Sum256([]byte(rpID))
		if !bytes.Equal(ad.RPIDHash[:], want[:]) {
			return errors.New("ctap: assertion RP ID hash mismatch")
		}
	}
	signed := make([]byte, len(assertion.AuthData)+len(clientDataHash))
	copy(signed, assertion.AuthData)
	copy(signed[len(assertion.AuthData):], clientDataHash)
	return verifyWithPublicKey(alg, pub, signed, assertion.Signature)
}
