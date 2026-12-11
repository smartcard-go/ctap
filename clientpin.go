package ctap

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/text/unicode/norm"
)

// CTAP 2.1 / 2.2 / 2.3 PIN/UV Auth Token permission flags (§6.5.5.7).
const (
	PermMakeCredential             uint8 = 0x01 // mc
	PermGetAssertion               uint8 = 0x02 // ga
	PermCredentialManagement       uint8 = 0x04 // cm
	PermBioEnrollment              uint8 = 0x08 // be
	PermLargeBlobWrite             uint8 = 0x10 // lbw
	PermAuthenticatorConfig        uint8 = 0x20 // acfg
	PermPersistentCredMgmtReadOnly uint8 = 0x40 // pcmr (CTAP 2.2/2.3 PPUAT)
)

// PINToken holds a decrypted CTAP2 pinUvAuthToken (or persistent PPUAT) and
// its protocol version (1 or 2). Call Clear when done to zero token material.
type PINToken struct {
	Protocol uint
	Token    []byte
}

// NewPersistentPINToken wraps raw Persistent PIN/UV Auth Token (PPUAT) bytes
// obtained previously via [Client.GetPersistentPINToken] or [Client.GetPersistentUVToken]
// for read-only credential management and metadata decryption (PIN Protocol 2).
func NewPersistentPINToken(raw []byte) *PINToken {
	return &PINToken{Protocol: 2, Token: bytes.Clone(raw)}
}

// Clear zeroes the token bytes in memory.
func (t *PINToken) Clear() {
	if t != nil {
		clear(t.Token)
	}
}

// Authenticate computes the CTAP2 pinUvAuthParam MAC over msg using t.
func (t *PINToken) Authenticate(msg []byte) []byte {
	mac := hmac.New(sha256.New, t.Token)
	mac.Write(msg)
	sum := mac.Sum(nil)
	if t.Protocol == 1 {
		return sum[:16]
	}
	return sum
}

// DecryptIdentifier decrypts authenticatorGetInfo's encIdentifier (0x19) using
// this Persistent PIN/UV Auth Token per CTAP 2.3 §6.4.
func (t *PINToken) DecryptIdentifier(encIdentifier []byte) ([]byte, error) {
	return decryptPPUATField(t.Token, encIdentifier, "encIdentifier")
}

// DecryptCredStoreState decrypts authenticatorGetInfo's encCredStoreState (0x1E)
// using this Persistent PIN/UV Auth Token per CTAP 2.3 §6.4.
func (t *PINToken) DecryptCredStoreState(encCredStoreState []byte) ([]byte, error) {
	return decryptPPUATField(t.Token, encCredStoreState, "encCredStoreState")
}

func decryptPPUATField(ppuat, ciphertext []byte, info string) ([]byte, error) {
	if len(ppuat) == 0 {
		return nil, errors.New("ctap: empty PPUAT")
	}
	if len(ciphertext) != 2*aes.BlockSize {
		return nil, fmt.Errorf("ctap: invalid %s length %d (want 32)", info, len(ciphertext))
	}
	salt := make([]byte, 32)
	key, err := hkdf.Key(sha256.New, ppuat, salt, info, 16)
	if err != nil {
		return nil, fmt.Errorf("ctap: HKDF(%s): %w", info, err)
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, aes.BlockSize)
	cipher.NewCBCDecrypter(block, ciphertext[:aes.BlockSize]).CryptBlocks(plain, ciphertext[aes.BlockSize:])
	return plain, nil
}

// GetPINRetries queries remaining PIN retry attempts (clientPIN subcommand 0x01).
func (c *Client) GetPINRetries(ctx context.Context) (retries int, powerCycleState bool, err error) {
	info, err := c.info(ctx)
	if err != nil {
		return 0, false, err
	}
	var resp struct {
		Retries         int  `cbor:"3,keyasint"`
		PowerCycleState bool `cbor:"4,keyasint,omitempty"`
	}
	if err := c.callCBOR(ctx, CmdClientPIN, map[int]any{
		1: info.PreferredPinProtocol(),
		2: uint(0x01), // getPINRetries
	}, &resp); err != nil {
		return 0, false, err
	}
	return resp.Retries, resp.PowerCycleState, nil
}

// GetUVRetries queries remaining built-in user verification (biometric) retries
// (CTAP 2.1 clientPIN subcommand 0x07).
func (c *Client) GetUVRetries(ctx context.Context) (int, error) {
	info, err := c.info(ctx)
	if err != nil {
		return 0, err
	}
	var resp struct {
		UVRetries int `cbor:"5,keyasint"`
	}
	if err := c.callCBOR(ctx, CmdClientPIN, map[int]any{
		1: info.PreferredPinProtocol(),
		2: uint(0x07), // getUVRetries
	}, &resp); err != nil {
		return 0, err
	}
	return resp.UVRetries, nil
}

func normalizePIN(pin []byte) []byte {
	return norm.NFC.Bytes(pin)
}

// SetPIN sets an initial FIDO2 PIN (clientPIN subcommand 0x03).
func (c *Client) SetPIN(ctx context.Context, newPIN []byte) error {
	normNew := normalizePIN(newPIN)
	defer clear(normNew)
	if err := c.validatePINLength(ctx, normNew); err != nil {
		return err
	}
	sess, err := c.establishPINChannel(ctx)
	if err != nil {
		return err
	}
	defer sess.clear()

	padded := padPIN(normNew)
	defer clear(padded)
	encNewPIN, err := sess.encrypt(padded)
	if err != nil {
		return err
	}
	if err := c.callCBOR(ctx, CmdClientPIN, map[int]any{
		1: sess.protocol,
		2: uint(0x03), // setPIN
		3: sess.platformCOSE,
		4: sess.authenticate(encNewPIN),
		5: encNewPIN,
	}, nil); err != nil {
		return err
	}
	c.cachedInfo = nil
	return nil
}

// ChangePIN changes an existing FIDO2 PIN (clientPIN subcommand 0x04).
func (c *Client) ChangePIN(ctx context.Context, oldPIN, newPIN []byte) error {
	normOld := normalizePIN(oldPIN)
	defer clear(normOld)
	normNew := normalizePIN(newPIN)
	defer clear(normNew)
	if err := c.validatePINLength(ctx, normNew); err != nil {
		return err
	}
	sess, err := c.establishPINChannel(ctx)
	if err != nil {
		return err
	}
	defer sess.clear()

	paddedNew := padPIN(normNew)
	defer clear(paddedNew)
	encNewPIN, err := sess.encrypt(paddedNew)
	if err != nil {
		return err
	}
	oldHash := sha256.Sum256(normOld)
	defer clear(oldHash[:])
	encOldHash, err := sess.encrypt(oldHash[:16])
	if err != nil {
		return err
	}
	authInput := make([]byte, len(encNewPIN)+len(encOldHash))
	copy(authInput, encNewPIN)
	copy(authInput[len(encNewPIN):], encOldHash)

	if err := c.callCBOR(ctx, CmdClientPIN, map[int]any{
		1: sess.protocol,
		2: uint(0x04), // changePIN
		3: sess.platformCOSE,
		4: sess.authenticate(authInput),
		5: encNewPIN,
		6: encOldHash,
	}, nil); err != nil {
		return err
	}
	c.cachedInfo = nil
	return nil
}

// GetPINToken obtains a pinUvAuthToken using pin. Uses CTAP 2.1 subcommand 0x09
// (with permissions) when supported, or falls back to CTAP 2.0 getPinToken (0x05).
func (c *Client) GetPINToken(ctx context.Context, pin []byte, permissions uint8, rpID string) (*PINToken, error) {
	normPIN := normalizePIN(pin)
	defer clear(normPIN)
	sess, err := c.establishPINChannel(ctx)
	if err != nil {
		return nil, err
	}
	defer sess.clear()

	pinHash := sha256.Sum256(normPIN)
	defer clear(pinHash[:])
	encHash, err := sess.encrypt(pinHash[:16])
	if err != nil {
		return nil, err
	}

	req := map[int]any{
		1: sess.protocol,
		3: sess.platformCOSE,
		6: encHash,
	}
	if permissions != 0 && sess.supportsPerms {
		req[2] = uint(0x09) // getPinUvAuthTokenUsingPinWithPermissions
		req[9] = uint(permissions)
		if rpID != "" {
			req[10] = rpID
		}
	} else {
		req[2] = uint(0x05) // getPinToken (CTAP 2.0)
	}

	var resp struct {
		PinToken []byte `cbor:"2,keyasint"`
	}
	if err := c.callCBOR(ctx, CmdClientPIN, req, &resp); err != nil {
		return nil, err
	}
	tok, err := sess.decrypt(resp.PinToken)
	if err != nil {
		return nil, err
	}
	return &PINToken{Protocol: sess.protocol, Token: tok}, nil
}

// GetUVToken obtains a pinUvAuthToken using built-in user verification (e.g.
// fingerprint touch) via CTAP 2.1 subcommand 0x06.
func (c *Client) GetUVToken(ctx context.Context, permissions uint8, rpID string) (*PINToken, error) {
	sess, err := c.establishPINChannel(ctx)
	if err != nil {
		return nil, err
	}
	defer sess.clear()

	req := map[int]any{
		1: sess.protocol,
		2: uint(0x06), // getPinUvAuthTokenUsingUvWithPermissions
		3: sess.platformCOSE,
		9: uint(permissions),
	}
	if rpID != "" {
		req[10] = rpID
	}
	var resp struct {
		PinToken []byte `cbor:"2,keyasint"`
	}
	if err := c.callCBOR(ctx, CmdClientPIN, req, &resp); err != nil {
		return nil, err
	}
	tok, err := sess.decrypt(resp.PinToken)
	if err != nil {
		return nil, err
	}
	return &PINToken{Protocol: sess.protocol, Token: tok}, nil
}

// GetPersistentPINToken acquires a CTAP 2.2/2.3 Persistent PIN/UV Auth Token
// (PPUAT) using pin with the read-only credential management permission
// ([PermPersistentCredMgmtReadOnly], 0x40) over PIN/UV Auth Protocol Two.
//
// The returned token persists across power cycles until the authenticator is
// reset or the PIN is changed, and can be used for read-only credential
// enumeration as well as decrypting encIdentifier and encCredStoreState.
func (c *Client) GetPersistentPINToken(ctx context.Context, pin []byte) (*PINToken, error) {
	info, err := c.info(ctx)
	if err != nil {
		return nil, err
	}
	if !info.SupportsPersistentAuthToken() || info.PreferredPinProtocol() != 2 {
		return nil, ErrUnsupported
	}
	return c.GetPINToken(ctx, pin, PermPersistentCredMgmtReadOnly, "")
}

// GetPersistentUVToken acquires a CTAP 2.2/2.3 Persistent PIN/UV Auth Token
// (PPUAT) using built-in user verification (e.g. fingerprint touch) with
// [PermPersistentCredMgmtReadOnly] (0x40) over PIN/UV Auth Protocol Two.
func (c *Client) GetPersistentUVToken(ctx context.Context) (*PINToken, error) {
	info, err := c.info(ctx)
	if err != nil {
		return nil, err
	}
	if !info.SupportsPersistentAuthToken() || info.PreferredPinProtocol() != 2 {
		return nil, ErrUnsupported
	}
	return c.GetUVToken(ctx, PermPersistentCredMgmtReadOnly, "")
}

func (c *Client) validatePINLength(ctx context.Context, pin []byte) error {
	minLen := uint(4)
	maxLen := uint(63)
	if info, err := c.info(ctx); err == nil {
		if info.MinPINLength > minLen {
			minLen = info.MinPINLength
		}
		// CTAP 2.2 maxPINLength (key 29).
		if info.MaxPINLength > 0 && info.MaxPINLength < maxLen {
			maxLen = info.MaxPINLength
		}
	}
	if uint(len(pin)) < minLen || uint(len(pin)) > maxLen {
		return fmt.Errorf("ctap: PIN length must be %d..%d UTF-8 bytes", minLen, maxLen)
	}
	return nil
}

type pinSession struct {
	protocol      uint
	supportsPerms bool
	platformCOSE  map[int]any
	hmacKey       []byte
	aesKey        []byte
}

func (s *pinSession) clear() {
	clear(s.hmacKey)
	clear(s.aesKey)
}

func (c *Client) establishPINChannel(ctx context.Context) (*pinSession, error) {
	info, err := c.info(ctx)
	if err != nil {
		return nil, err
	}
	proto := info.PreferredPinProtocol()

	var resp struct {
		KeyAgreement map[int]any `cbor:"1,keyasint"`
	}
	if err := c.callCBOR(ctx, CmdClientPIN, map[int]any{
		1: proto,
		2: uint(0x02), // getKeyAgreement
	}, &resp); err != nil {
		return nil, err
	}
	peerPub, err := parseCOSEP256(resp.KeyAgreement)
	if err != nil {
		return nil, err
	}

	ephem, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sharedZ, err := ephem.ECDH(peerPub)
	if err != nil {
		return nil, fmt.Errorf("ctap: ECDH: %w", err)
	}
	defer clear(sharedZ)

	sess := &pinSession{
		protocol:      proto,
		supportsPerms: info.Options["pinUvAuthToken"],
		platformCOSE:  encodeCOSEP256(ephem.PublicKey()),
	}
	if proto == 2 {
		salt := make([]byte, 32)
		hmacKey, err := hkdf.Key(sha256.New, sharedZ, salt, "CTAP2 HMAC key", 32)
		if err != nil {
			return nil, err
		}
		aesKey, err := hkdf.Key(sha256.New, sharedZ, salt, "CTAP2 AES key", 32)
		if err != nil {
			clear(hmacKey)
			return nil, err
		}
		sess.hmacKey = hmacKey
		sess.aesKey = aesKey
	} else {
		h := sha256.Sum256(sharedZ)
		sess.hmacKey = bytes.Clone(h[:])
		sess.aesKey = bytes.Clone(h[:])
		clear(h[:])
	}
	return sess, nil
}

func (s *pinSession) encrypt(plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.aesKey)
	if err != nil {
		return nil, err
	}
	if s.protocol == 2 {
		iv := make([]byte, aes.BlockSize)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		ct := make([]byte, len(plain))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
		return append(iv, ct...), nil
	}
	iv := make([]byte, aes.BlockSize)
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
	return ct, nil
}

func (s *pinSession) decrypt(ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.aesKey)
	if err != nil {
		return nil, err
	}
	var iv, body []byte
	if s.protocol == 2 {
		if len(ct) < 2*aes.BlockSize || (len(ct)-aes.BlockSize)%aes.BlockSize != 0 {
			return nil, errors.New("ctap: invalid protocol-2 ciphertext length")
		}
		iv = ct[:aes.BlockSize]
		body = ct[aes.BlockSize:]
	} else {
		if len(ct) < aes.BlockSize || len(ct)%aes.BlockSize != 0 {
			return nil, errors.New("ctap: invalid protocol-1 ciphertext length")
		}
		iv = make([]byte, aes.BlockSize)
		body = ct
	}
	plain := make([]byte, len(body))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, body)
	return plain, nil
}

func (s *pinSession) authenticate(msg []byte) []byte {
	mac := hmac.New(sha256.New, s.hmacKey)
	mac.Write(msg)
	sum := mac.Sum(nil)
	if s.protocol == 1 {
		return sum[:16]
	}
	return sum
}

func padPIN(pin []byte) []byte {
	out := make([]byte, 64)
	copy(out, pin)
	return out
}

func encodeCOSEP256(pub *ecdh.PublicKey) map[int]any {
	raw := pub.Bytes()
	return map[int]any{
		1:  2,   // kty: EC2
		3:  -25, // alg: ECDH-ES+HKDF-256
		-1: 1,   // crv: P-256
		-2: bytes.Clone(raw[1:33]),
		-3: bytes.Clone(raw[33:65]),
	}
}

func parseCOSEP256(m map[int]any) (*ecdh.PublicKey, error) {
	xBytes, okX := m[-2].([]byte)
	yBytes, okY := m[-3].([]byte)
	if !okX || !okY || len(xBytes) != 32 || len(yBytes) != 32 {
		return nil, errors.New("ctap: invalid COSE P-256 key agreement key")
	}
	uncomp := make([]byte, 65)
	uncomp[0] = 0x04
	copy(uncomp[1:33], xBytes)
	copy(uncomp[33:65], yBytes)
	return ecdh.P256().NewPublicKey(uncomp)
}
