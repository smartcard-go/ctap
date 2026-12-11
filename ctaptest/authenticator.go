// Package ctaptest provides a complete in-memory FIDO CTAP1 (U2F) + CTAP 2.0 +
// CTAP 2.1-PRE + CTAP 2.1 + CTAP 2.2 virtual authenticator for hardware-free
// testing over both USB CTAPHID (via hidtest) and ISO/IEC 7816-4 (via pcsctest).
package ctaptest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/hid/hidtest"
	"github.com/smartcard-go/iso7816"
)

type storedCred struct {
	rpID        string
	rpName      string
	rpIDHash    []byte
	userID      []byte
	userName    string
	displayName string
	credID      []byte
	priv        *ecdsa.PrivateKey
	signCount   uint32
}

type u2fKey struct {
	appHash []byte
	priv    *ecdsa.PrivateKey
	counter uint32
}

// Authenticator is an in-memory FIDO authenticator supporting CTAP 1.0 (U2F),
// CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1, and CTAP 2.2.
type Authenticator struct {
	mu              sync.Mutex
	versions        []string
	aaguid          []byte
	firmwareVersion uint
	kaKey           *ecdh.PrivateKey
	attCert         *x509.Certificate
	attKey          *ecdsa.PrivateKey

	pin                 []byte
	pinRetries          int
	uvRetries           int
	minPINLen           uint
	maxPINLen           uint
	forcePINChange      bool
	alwaysUV            bool
	enterpriseAttest    bool
	pinComplexity       bool
	pinToken            []byte
	pinTokenProto       uint
	creds               []*storedCred
	u2fKeys             map[string]*u2fKey
	bioTemplates        []ctap.BioTemplate
	nextTemplateID      byte
	largeBlob           []byte
	winkCount           int
	selectCount         int
	emitKeepAlive       bool
	usePreviewOpcodes   bool

	// Enumeration cursors.
	enumRPs     []string
	enumRPIdx   int
	enumCreds   []*storedCred
	enumCredIdx int

	// CTAPHID reassembly state.
	nextCID uint32
	rxCID   uint32
	rxCmd   byte
	rxTotal int
	rxBuf   []byte

	// ISO 7816-4 applet state.
	fidoSelected bool
}

// New returns a virtual CTAP 1.0 / 2.0 / 2.1 / 2.2 authenticator with one
// pre-seeded discoverable credential (github.com/alice) and valid empty large-blob storage.
func New() *Authenticator {
	ka, _ := ecdh.P256().GenerateKey(rand.Reader)
	attKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	attTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ctaptest Attestation"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	attDER, _ := x509.CreateCertificate(rand.Reader, attTmpl, attTmpl, &attKey.PublicKey, attKey)
	attCert, _ := x509.ParseCertificate(attDER)

	emptyBlob, _ := cbor.Marshal([]any{})
	sum := sha256.Sum256(emptyBlob)
	initBlob := append(emptyBlob, sum[:16]...)

	seedKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rpHash := sha256.Sum256([]byte("github.com"))

	return &Authenticator{
		versions:        []string{ctap.VersionU2FV2, ctap.VersionFIDO20, ctap.VersionFIDO21Pre, ctap.VersionFIDO21, ctap.VersionFIDO22},
		aaguid:          []byte{0x2f, 0xc0, 0x57, 0x9f, 0x81, 0x13, 0x47, 0xea, 0xb1, 0x16, 0xbb, 0x5a, 0x8d, 0xb9, 0x20, 0x2a},
		firmwareVersion: 0x050704,
		kaKey:           ka,
		attCert:         attCert,
		attKey:          attKey,
		pinRetries:      8,
		uvRetries:       3,
		minPINLen:       4,
		maxPINLen:       63,
		nextCID:         0x00010001,
		nextTemplateID:  1,
		u2fKeys:         map[string]*u2fKey{},
		largeBlob:       initBlob,
		emitKeepAlive:   true,
		creds: []*storedCred{{
			rpID:        "github.com",
			rpName:      "GitHub",
			rpIDHash:    bytes.Clone(rpHash[:]),
			userID:      []byte{0x01, 0x02, 0x03, 0x04},
			userName:    "alice",
			displayName: "Alice",
			credID:      []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02},
			priv:        seedKey,
		}},
	}
}

// SetVersions overrides the advertised CTAP versions (e.g. to simulate a
// CTAP 2.1-PRE-only or CTAP 2.0-only security key).
func (a *Authenticator) SetVersions(versions ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.versions = append([]string(nil), versions...)
	a.usePreviewOpcodes = false
	has21 := false
	has21Pre := false
	for _, v := range versions {
		if v == ctap.VersionFIDO21 || v == ctap.VersionFIDO22 {
			has21 = true
		}
		if v == ctap.VersionFIDO21Pre {
			has21Pre = true
		}
	}
	if !has21 && has21Pre {
		a.usePreviewOpcodes = true
	}
}

// SetFirmwareVersion sets the firmwareVersion integer reported in GetInfo.
func (a *Authenticator) SetFirmwareVersion(fw uint) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.firmwareVersion = fw
}

// WinkCount returns how many times CTAPHID_WINK was called.
func (a *Authenticator) WinkCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.winkCount
}

// SelectCount returns how many times CTAP 2.1 authenticatorSelection was called.
func (a *Authenticator) SelectCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.selectCount
}

// HIDHandler returns a [hidtest.PacketHandler] speaking full 64-byte CTAPHID framing.
func (a *Authenticator) HIDHandler() hidtest.PacketHandler {
	return func(pkt []byte) ([][]byte, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if len(pkt) < 7 {
			return nil, nil
		}
		cid := binary.BigEndian.Uint32(pkt[0:4])
		if pkt[4]&0x80 != 0 {
			a.rxCID = cid
			a.rxCmd = pkt[4]
			a.rxTotal = int(binary.BigEndian.Uint16(pkt[5:7]))
			a.rxBuf = append(a.rxBuf[:0], pkt[7:min(len(pkt), 7+a.rxTotal)]...)
		} else if cid == a.rxCID {
			rem := a.rxTotal - len(a.rxBuf)
			a.rxBuf = append(a.rxBuf, pkt[5:min(len(pkt), 5+rem)]...)
		}
		if len(a.rxBuf) < a.rxTotal {
			return nil, nil
		}
		payload := bytes.Clone(a.rxBuf[:a.rxTotal])
		cmd := a.rxCmd
		a.rxBuf = nil
		a.rxTotal = 0

		switch cmd {
		case 0x86: // CTAPHID_INIT
			assigned := a.nextCID
			a.nextCID++
			resp := make([]byte, 17)
			copy(resp[0:8], payload)
			binary.BigEndian.PutUint32(resp[8:12], assigned)
			resp[12] = 2 // CTAPHID protocol version 2
			resp[13] = byte(a.firmwareVersion >> 16)
			resp[14] = byte(a.firmwareVersion >> 8)
			resp[15] = byte(a.firmwareVersion)
			resp[16] = ctap.CapWink | ctap.CapCBOR
			return frameHID(cid, 0x86, resp), nil

		case 0x81: // CTAPHID_PING
			return frameHID(cid, 0x81, payload), nil

		case 0x88: // CTAPHID_WINK
			a.winkCount++
			return frameHID(cid, 0x88, nil), nil

		case 0x83: // CTAPHID_MSG (CTAP1 / U2F)
			resp := a.handleAPDU(payload)
			return frameHID(cid, 0x83, resp), nil

		case 0x90: // CTAPHID_CBOR
			var pkts [][]byte
			if a.emitKeepAlive {
				pkts = append(pkts, frameHID(cid, 0xBB, []byte{byte(ctap.KeepAliveProcessing)})...)
			}
			resp := a.handleCBOR(payload)
			pkts = append(pkts, frameHID(cid, 0x90, resp)...)
			return pkts, nil
		}
		return frameHID(cid, 0xBF, []byte{ctap.StatusInvalidCommand}), nil
	}
}

// ISO7816Responder returns an ISO/IEC 7816-4 APDU responder suitable for pcsctest.
func (a *Authenticator) ISO7816Responder() func([]byte) ([]byte, error) {
	return func(raw []byte) ([]byte, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		cmd, err := iso7816.ParseCommand(raw)
		if err != nil {
			return []byte{0x6F, 0x00}, nil
		}
		if cmd.INS == 0xA4 && cmd.P1 == 0x04 {
			if bytes.Equal(cmd.Data, ctap.FIDO2AID) {
				a.fidoSelected = true
				return append([]byte("U2F_V2"), 0x90, 0x00), nil
			}
			a.fidoSelected = false
			return []byte{0x6A, 0x82}, nil
		}
		if !a.fidoSelected {
			return []byte{0x6A, 0x82}, nil
		}
		if cmd.CLA == 0x80 && cmd.INS == 0x10 {
			return append(a.handleCBOR(cmd.Data), 0x90, 0x00), nil
		}
		return a.handleAPDU(raw), nil
	}
}

// HandleRawCBOR dispatches a raw CTAP2 message (cmd || cborPayload) directly.
// Useful for embedding inside multi-applet emulators like yktest.
func (a *Authenticator) HandleRawCBOR(data []byte) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.handleCBOR(data)
}

func frameHID(cid uint32, cmd byte, data []byte) [][]byte {
	const pktSize = 64
	var pkts [][]byte
	initPkt := make([]byte, pktSize)
	binary.BigEndian.PutUint32(initPkt[0:4], cid)
	initPkt[4] = cmd | 0x80
	binary.BigEndian.PutUint16(initPkt[5:7], uint16(len(data)))
	written := copy(initPkt[7:], data)
	pkts = append(pkts, initPkt)

	seq := byte(0)
	for written < len(data) {
		p := make([]byte, pktSize)
		binary.BigEndian.PutUint32(p[0:4], cid)
		p[4] = seq
		written += copy(p[5:], data[written:])
		seq++
		pkts = append(pkts, p)
	}
	return pkts
}

func (a *Authenticator) handleAPDU(raw []byte) []byte {
	cmd, err := iso7816.ParseCommand(raw)
	if err != nil {
		return []byte{0x6F, 0x00}
	}
	switch cmd.INS {
	case 0x03: // U2F VERSION
		return append([]byte("U2F_V2"), 0x90, 0x00)
	case 0x01: // U2F REGISTER
		if len(cmd.Data) != 64 {
			return []byte{0x67, 0x00}
		}
		chalHash := cmd.Data[0:32]
		appHash := cmd.Data[32:64]
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		ecdhPriv, _ := priv.ECDH()
		pubBytes := ecdhPriv.PublicKey().Bytes()
		kh := make([]byte, 32)
		_, _ = rand.Read(kh)
		a.u2fKeys[string(kh)] = &u2fKey{appHash: bytes.Clone(appHash), priv: priv, counter: 1}

		// Sign 0x00 || appHash || chalHash || kh || pubBytes with attKey.
		var toSign bytes.Buffer
		toSign.WriteByte(0x00)
		toSign.Write(appHash)
		toSign.Write(chalHash)
		toSign.Write(kh)
		toSign.Write(pubBytes)
		digest := sha256.Sum256(toSign.Bytes())
		sig, _ := ecdsa.SignASN1(rand.Reader, a.attKey, digest[:])

		var resp bytes.Buffer
		resp.WriteByte(0x05)
		resp.Write(pubBytes)
		resp.WriteByte(byte(len(kh)))
		resp.Write(kh)
		resp.Write(a.attCert.Raw)
		resp.Write(sig)
		resp.Write([]byte{0x90, 0x00})
		return resp.Bytes()

	case 0x02: // U2F AUTHENTICATE
		if len(cmd.Data) < 66 {
			return []byte{0x67, 0x00}
		}
		chalHash := cmd.Data[0:32]
		appHash := cmd.Data[32:64]
		khLen := int(cmd.Data[64])
		if len(cmd.Data) < 65+khLen {
			return []byte{0x67, 0x00}
		}
		kh := cmd.Data[65 : 65+khLen]
		k, ok := a.u2fKeys[string(kh)]
		if !ok || !bytes.Equal(k.appHash, appHash) {
			return []byte{0x6A, 0x80}
		}
		if cmd.P1 == ctap.U2FControlCheckOnly {
			return []byte{0x69, 0x85}
		}
		k.counter++
		var ctr [4]byte
		binary.BigEndian.PutUint32(ctr[:], k.counter)
		var toSign bytes.Buffer
		toSign.Write(appHash)
		toSign.WriteByte(0x01)
		toSign.Write(ctr[:])
		toSign.Write(chalHash)
		digest := sha256.Sum256(toSign.Bytes())
		sig, _ := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])

		var resp bytes.Buffer
		resp.WriteByte(0x01)
		resp.Write(ctr[:])
		resp.Write(sig)
		resp.Write([]byte{0x90, 0x00})
		return resp.Bytes()
	}
	return []byte{0x6D, 0x00}
}

func (a *Authenticator) handleCBOR(data []byte) []byte {
	if len(data) < 1 {
		return []byte{ctap.StatusInvalidCBOR}
	}
	cmd := data[0]
	payload := data[1:]

	var status byte
	var body any
	switch cmd {
	case ctap.CmdGetInfo:
		status, body = a.doGetInfo()
	case ctap.CmdMakeCredential:
		status, body = a.doMakeCredential(payload)
	case ctap.CmdGetAssertion:
		status, body = a.doGetAssertion(payload)
	case ctap.CmdClientPIN:
		status, body = a.doClientPIN(payload)
	case ctap.CmdReset:
		a.pin = nil
		a.pinRetries = 8
		a.creds = nil
		a.bioTemplates = nil
		status = ctap.StatusOK
	case ctap.CmdSelection:
		a.selectCount++
		status = ctap.StatusOK
	case ctap.CmdCredentialManagement, ctap.CmdCredentialManagementPre:
		status, body = a.doCredMgmt(payload)
	case ctap.CmdBioEnrollment, ctap.CmdBioEnrollmentPre:
		status, body = a.doBioEnroll(payload)
	case ctap.CmdLargeBlobs:
		status, body = a.doLargeBlobs(payload)
	case ctap.CmdAuthenticatorConfig:
		status, body = a.doConfig(payload)
	default:
		status = ctap.StatusInvalidCommand
	}

	out := []byte{status}
	if status == ctap.StatusOK && body != nil {
		b, err := cbor.Marshal(body)
		if err != nil {
			return []byte{ctap.StatusInvalidCBOR}
		}
		out = append(out, b...)
	}
	return out
}

func (a *Authenticator) doGetInfo() (byte, any) {
	rem := uint(100 - len(a.creds))
	opts := map[string]bool{
		"rk":             true,
		"up":             true,
		"clientPin":      len(a.pin) > 0,
		"pinUvAuthToken": true,
		"alwaysUv":       a.alwaysUV,
		"authnrCfg":      true,
		"largeBlobs":     true,
		"ep":             a.enterpriseAttest,
		"uv":             len(a.bioTemplates) > 0,
	}
	if a.usePreviewOpcodes {
		opts["credentialMgmtPreview"] = true
		opts["userVerificationMgmtPreview"] = len(a.bioTemplates) > 0
	} else {
		opts["credMgmt"] = true
		opts["bioEnroll"] = len(a.bioTemplates) > 0
	}
	return ctap.StatusOK, map[int]any{
		1:  a.versions,
		2:  []string{"credProtect", "hmac-secret", "hmac-secret-mc", "largeBlobKey", "minPinLength"},
		3:  a.aaguid,
		4:  opts,
		5:  uint(1200),
		6:  []uint{2, 1},
		7:  uint(8),
		8:  uint(128),
		9:  []string{"usb", "nfc"},
		10: []map[string]any{{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}},
		11: uint(2048),
		12: a.forcePINChange,
		13: a.minPINLen,
		14: a.firmwareVersion,
		19: map[string]uint{"FIPS-CMVP-2": 2},
		20: rem,
		22: []string{"packed", "fido-u2f"},
		24: false,
		26: []string{"usb"},
		27: a.pinComplexity,
		29: a.maxPINLen,
	}
}

func (a *Authenticator) doMakeCredential(payload []byte) (byte, any) {
	var req map[int]any
	if err := cbor.Unmarshal(payload, &req); err != nil {
		return ctap.StatusInvalidCBOR, nil
	}
	rpMap, _ := req[2].(map[any]any)
	userMap, _ := req[3].(map[any]any)
	rpID, _ := rpMap["id"].(string)
	rpName, _ := rpMap["name"].(string)
	userID := asBytes(userMap["id"])
	userName, _ := userMap["name"].(string)
	displayName, _ := userMap["displayName"].(string)

	rpHash := sha256.Sum256([]byte(rpID))
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := make([]byte, 16)
	_, _ = rand.Read(credID)

	a.creds = append(a.creds, &storedCred{
		rpID:        rpID,
		rpName:      rpName,
		rpIDHash:    bytes.Clone(rpHash[:]),
		userID:      userID,
		userName:    userName,
		displayName: displayName,
		credID:      credID,
		priv:        priv,
	})

	// Build minimal WebAuthn authenticatorData: rpIdHash(32) || flags(1) || signCount(4) || aaguid(16) || credIdLen(2) || credId.
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(0x41) // UP | AT
	authData.Write([]byte{0, 0, 0, 1})
	authData.Write(a.aaguid)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(credID)))
	authData.Write(l[:])
	authData.Write(credID)

	return ctap.StatusOK, map[int]any{
		1: "none",
		2: authData.Bytes(),
		3: map[string]any{},
	}
}

func (a *Authenticator) doGetAssertion(payload []byte) (byte, any) {
	var req map[int]any
	if err := cbor.Unmarshal(payload, &req); err != nil {
		return ctap.StatusInvalidCBOR, nil
	}
	rpID, _ := req[1].(string)
	clientDataHash := asBytes(req[2])

	var matched *storedCred
	for _, cr := range a.creds {
		if cr.rpID == rpID {
			matched = cr
			break
		}
	}
	if matched == nil {
		return ctap.StatusNoCredentials, nil
	}
	matched.signCount++
	var authData bytes.Buffer
	authData.Write(matched.rpIDHash)
	authData.WriteByte(0x01) // UP
	var ctr [4]byte
	binary.BigEndian.PutUint32(ctr[:], matched.signCount)
	authData.Write(ctr[:])

	h := sha256.New()
	h.Write(authData.Bytes())
	h.Write(clientDataHash)
	sig, _ := ecdsa.SignASN1(rand.Reader, matched.priv, h.Sum(nil))

	return ctap.StatusOK, map[int]any{
		1: map[string]any{"type": "public-key", "id": matched.credID},
		2: authData.Bytes(),
		3: sig,
		4: map[string]any{"id": matched.userID, "name": matched.userName, "displayName": matched.displayName},
		5: uint(1),
	}
}

func (a *Authenticator) doClientPIN(payload []byte) (byte, any) {
	var req map[int]any
	if err := cbor.Unmarshal(payload, &req); err != nil {
		return ctap.StatusInvalidCBOR, nil
	}
	proto := asUint(req[1])
	subCmd := asUint(req[2])

	switch subCmd {
	case 0x01: // getPINRetries
		return ctap.StatusOK, map[int]any{3: a.pinRetries}
	case 0x07: // getUVRetries
		return ctap.StatusOK, map[int]any{5: a.uvRetries}
	case 0x02: // getKeyAgreement
		raw := a.kaKey.PublicKey().Bytes()
		return ctap.StatusOK, map[int]any{
			1: map[int]any{1: 2, 3: -25, -1: 1, -2: bytes.Clone(raw[1:33]), -3: bytes.Clone(raw[33:65])},
		}
	case 0x03: // setPIN
		if len(a.pin) > 0 {
			return ctap.StatusPINAuthInvalid, nil
		}
		hk, ak, ok := deriveKeys(a.kaKey, proto, req[3])
		if !ok {
			return ctap.StatusInvalidParameter, nil
		}
		encNew := asBytes(req[5])
		if !checkMAC(proto, hk, encNew, asBytes(req[4])) {
			return ctap.StatusPINAuthInvalid, nil
		}
		plain, ok := decAES(proto, ak, encNew)
		if !ok {
			return ctap.StatusInvalidParameter, nil
		}
		newPIN := bytes.TrimRight(plain, "\x00")
		if uint(len(newPIN)) < a.minPINLen || uint(len(newPIN)) > a.maxPINLen {
			return ctap.StatusPINPolicyViolation, nil
		}
		a.pin = bytes.Clone(newPIN)
		a.pinRetries = 8
		return ctap.StatusOK, nil

	case 0x04: // changePIN
		if len(a.pin) == 0 {
			return ctap.StatusPINNotSet, nil
		}
		hk, ak, ok := deriveKeys(a.kaKey, proto, req[3])
		if !ok {
			return ctap.StatusInvalidParameter, nil
		}
		encNew, encOld := asBytes(req[5]), asBytes(req[6])
		if !checkMAC(proto, hk, append(bytes.Clone(encNew), encOld...), asBytes(req[4])) {
			return ctap.StatusPINAuthInvalid, nil
		}
		oldPlain, ok := decAES(proto, ak, encOld)
		if !ok {
			return ctap.StatusInvalidParameter, nil
		}
		want := sha256.Sum256(a.pin)
		if !bytes.Equal(oldPlain, want[:16]) {
			a.pinRetries--
			return ctap.StatusPINInvalid, nil
		}
		newPlain, ok := decAES(proto, ak, encNew)
		if !ok {
			return ctap.StatusInvalidParameter, nil
		}
		newPIN := bytes.TrimRight(newPlain, "\x00")
		if uint(len(newPIN)) < a.minPINLen {
			return ctap.StatusPINPolicyViolation, nil
		}
		a.pin = bytes.Clone(newPIN)
		a.pinRetries = 8
		a.forcePINChange = false
		return ctap.StatusOK, nil

	case 0x05, 0x09: // getPinToken / getPinUvAuthTokenUsingPinWithPermissions
		if len(a.pin) == 0 {
			return ctap.StatusPINNotSet, nil
		}
		_, ak, ok := deriveKeys(a.kaKey, proto, req[3])
		if !ok {
			return ctap.StatusInvalidParameter, nil
		}
		plain, ok := decAES(proto, ak, asBytes(req[6]))
		if !ok {
			return ctap.StatusInvalidParameter, nil
		}
		want := sha256.Sum256(a.pin)
		if !bytes.Equal(plain, want[:16]) {
			a.pinRetries--
			return ctap.StatusPINInvalid, nil
		}
		a.pinRetries = 8
		tok := make([]byte, 32)
		_, _ = rand.Read(tok)
		a.pinToken = tok
		a.pinTokenProto = proto
		return ctap.StatusOK, map[int]any{2: encAES(proto, ak, tok)}

	case 0x06: // getPinUvAuthTokenUsingUvWithPermissions
		_, ak, ok := deriveKeys(a.kaKey, proto, req[3])
		if !ok {
			return ctap.StatusInvalidParameter, nil
		}
		tok := make([]byte, 32)
		_, _ = rand.Read(tok)
		a.pinToken = tok
		a.pinTokenProto = proto
		return ctap.StatusOK, map[int]any{2: encAES(proto, ak, tok)}
	}
	return ctap.StatusUnsupportedOption, nil
}

func (a *Authenticator) doCredMgmt(payload []byte) (byte, any) {
	var req map[int]any
	if err := cbor.Unmarshal(payload, &req); err != nil {
		return ctap.StatusInvalidCBOR, nil
	}
	switch asUint(req[1]) {
	case 0x01:
		return ctap.StatusOK, map[int]any{1: uint(len(a.creds)), 2: uint(100 - len(a.creds))}
	case 0x02:
		seen := map[string]bool{}
		a.enumRPs = nil
		for _, cr := range a.creds {
			if !seen[cr.rpID] {
				seen[cr.rpID] = true
				a.enumRPs = append(a.enumRPs, cr.rpID)
			}
		}
		if len(a.enumRPs) == 0 {
			return ctap.StatusNoCredentials, nil
		}
		a.enumRPIdx = 1
		return ctap.StatusOK, a.rpEntry(a.enumRPs[0], true)
	case 0x03:
		if a.enumRPIdx >= len(a.enumRPs) {
			return ctap.StatusNoCredentials, nil
		}
		rp := a.enumRPs[a.enumRPIdx]
		a.enumRPIdx++
		return ctap.StatusOK, a.rpEntry(rp, false)
	case 0x04:
		sub, _ := req[2].(map[any]any)
		rpHash := asBytes(sub[uint64(1)])
		a.enumCreds = nil
		for _, cr := range a.creds {
			if bytes.Equal(cr.rpIDHash, rpHash) {
				a.enumCreds = append(a.enumCreds, cr)
			}
		}
		if len(a.enumCreds) == 0 {
			return ctap.StatusNoCredentials, nil
		}
		a.enumCredIdx = 1
		return ctap.StatusOK, credEntry(a.enumCreds[0], uint(len(a.enumCreds)), true)
	case 0x05:
		if a.enumCredIdx >= len(a.enumCreds) {
			return ctap.StatusNoCredentials, nil
		}
		cr := a.enumCreds[a.enumCredIdx]
		a.enumCredIdx++
		return ctap.StatusOK, credEntry(cr, 0, false)
	case 0x06: // deleteCredential
		sub, _ := req[2].(map[any]any)
		desc, _ := sub[uint64(2)].(map[any]any)
		id := asBytes(desc["id"])
		for i, cr := range a.creds {
			if bytes.Equal(cr.credID, id) {
				a.creds = append(a.creds[:i], a.creds[i+1:]...)
				return ctap.StatusOK, nil
			}
		}
		return ctap.StatusNoCredentials, nil
	case 0x07: // updateUserInformation
		sub, _ := req[2].(map[any]any)
		desc, _ := sub[uint64(2)].(map[any]any)
		user, _ := sub[uint64(3)].(map[any]any)
		id := asBytes(desc["id"])
		for _, cr := range a.creds {
			if bytes.Equal(cr.credID, id) {
				if n, ok := user["name"].(string); ok {
					cr.userName = n
				}
				if dn, ok := user["displayName"].(string); ok {
					cr.displayName = dn
				}
				return ctap.StatusOK, nil
			}
		}
		return ctap.StatusNoCredentials, nil
	}
	return ctap.StatusInvalidSubcommand, nil
}

func (a *Authenticator) doBioEnroll(payload []byte) (byte, any) {
	var req map[int]any
	if err := cbor.Unmarshal(payload, &req); err != nil {
		return ctap.StatusInvalidCBOR, nil
	}
	switch asUint(req[2]) {
	case 0x07: // getFingerprintSensorInfo
		return ctap.StatusOK, map[int]any{1: uint(1), 2: uint(1), 3: uint(2), 7: uint(64)}
	case 0x01: // enrollBegin
		tid := []byte{a.nextTemplateID}
		a.nextTemplateID++
		a.bioTemplates = append(a.bioTemplates, ctap.BioTemplate{ID: tid})
		return ctap.StatusOK, map[int]any{4: tid, 5: uint(0), 6: uint(1)}
	case 0x02: // enrollCaptureNextSample
		return ctap.StatusOK, map[int]any{5: uint(0), 6: uint(0)}
	case 0x03: // cancel
		return ctap.StatusOK, nil
	case 0x04: // enumerateEnrollments
		if len(a.bioTemplates) == 0 {
			return ctap.StatusInvalidOption, nil
		}
		return ctap.StatusOK, map[int]any{7: a.bioTemplates}
	case 0x05: // setFriendlyName
		sub, _ := req[3].(map[any]any)
		tid := asBytes(sub[uint64(1)])
		name, _ := sub[uint64(2)].(string)
		for i := range a.bioTemplates {
			if bytes.Equal(a.bioTemplates[i].ID, tid) {
				a.bioTemplates[i].FriendlyName = name
				return ctap.StatusOK, nil
			}
		}
		return ctap.StatusInvalidOption, nil
	case 0x06: // removeEnrollment
		sub, _ := req[3].(map[any]any)
		tid := asBytes(sub[uint64(1)])
		for i := range a.bioTemplates {
			if bytes.Equal(a.bioTemplates[i].ID, tid) {
				a.bioTemplates = append(a.bioTemplates[:i], a.bioTemplates[i+1:]...)
				return ctap.StatusOK, nil
			}
		}
		return ctap.StatusInvalidOption, nil
	}
	return ctap.StatusInvalidSubcommand, nil
}

func (a *Authenticator) doLargeBlobs(payload []byte) (byte, any) {
	var req map[int]any
	if err := cbor.Unmarshal(payload, &req); err != nil {
		return ctap.StatusInvalidCBOR, nil
	}
	offset := int(asUint(req[3]))
	if getLen := int(asUint(req[1])); getLen > 0 {
		if offset >= len(a.largeBlob) {
			return ctap.StatusOK, map[int]any{1: []byte{}}
		}
		end := min(offset+getLen, len(a.largeBlob))
		return ctap.StatusOK, map[int]any{1: bytes.Clone(a.largeBlob[offset:end])}
	}
	frag := asBytes(req[2])
	if offset == 0 {
		total := int(asUint(req[4]))
		a.largeBlob = make([]byte, total)
	}
	copy(a.largeBlob[offset:], frag)
	return ctap.StatusOK, nil
}

func (a *Authenticator) doConfig(payload []byte) (byte, any) {
	var req map[int]any
	if err := cbor.Unmarshal(payload, &req); err != nil {
		return ctap.StatusInvalidCBOR, nil
	}
	switch asUint(req[1]) {
	case 0x01: // enableEnterpriseAttestation
		a.enterpriseAttest = true
		return ctap.StatusOK, nil
	case 0x02: // setMinPINLength
		if sub, ok := req[2].(map[any]any); ok {
			if v, ok := sub[uint64(1)]; ok {
				a.minPINLen = asUint(v)
			}
			if v, ok := sub[uint64(3)].(bool); ok {
				a.forcePINChange = v
			}
			if v, ok := sub[uint64(4)].(bool); ok {
				a.pinComplexity = v
			}
		}
		return ctap.StatusOK, nil
	case 0x03: // toggleAlwaysUv
		a.alwaysUV = !a.alwaysUV
		return ctap.StatusOK, nil
	}
	return ctap.StatusInvalidSubcommand, nil
}

func (a *Authenticator) rpEntry(rpID string, withTotal bool) map[int]any {
	var name string
	var hash []byte
	for _, cr := range a.creds {
		if cr.rpID == rpID {
			name, hash = cr.rpName, cr.rpIDHash
			break
		}
	}
	m := map[int]any{3: map[string]any{"id": rpID, "name": name}, 4: hash}
	if withTotal {
		m[5] = uint(len(a.enumRPs))
	}
	return m
}

func credEntry(cr *storedCred, total uint, withTotal bool) map[int]any {
	m := map[int]any{
		6:  map[string]any{"id": cr.userID, "name": cr.userName, "displayName": cr.displayName},
		7:  map[string]any{"type": "public-key", "id": cr.credID},
		10: uint(1),
	}
	if cr.priv != nil {
		x := make([]byte, 32)
		y := make([]byte, 32)
		cr.priv.PublicKey.X.FillBytes(x)
		cr.priv.PublicKey.Y.FillBytes(y)
		m[8] = map[int]any{
			1:  ctap.COSEKeyTypeEC2,
			3:  -7, // ES256
			-1: ctap.COSECurveP256,
			-2: x,
			-3: y,
		}
	}
	if withTotal {
		m[9] = total
	}
	return m
}

func deriveKeys(ka *ecdh.PrivateKey, proto uint, rawPeer any) (hk, ak []byte, ok bool) {
	peerMap, ok := rawPeer.(map[any]any)
	if !ok {
		return nil, nil, false
	}
	x, y := asBytes(peerMap[int64(-2)]), asBytes(peerMap[int64(-3)])
	if len(x) != 32 || len(y) != 32 {
		return nil, nil, false
	}
	u := make([]byte, 65)
	u[0] = 0x04
	copy(u[1:33], x)
	copy(u[33:65], y)
	pub, err := ecdh.P256().NewPublicKey(u)
	if err != nil {
		return nil, nil, false
	}
	z, err := ka.ECDH(pub)
	if err != nil {
		return nil, nil, false
	}
	if proto == 2 {
		salt := make([]byte, 32)
		hk, _ = hkdf.Key(sha256.New, z, salt, "CTAP2 HMAC key", 32)
		ak, _ = hkdf.Key(sha256.New, z, salt, "CTAP2 AES key", 32)
		return hk, ak, true
	}
	h := sha256.Sum256(z)
	return h[:], h[:], true
}

func checkMAC(proto uint, key, msg, got []byte) bool {
	if len(key) == 0 {
		return false
	}
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	sum := m.Sum(nil)
	if proto == 1 {
		sum = sum[:16]
	}
	return hmac.Equal(sum, got)
}

func encAES(proto uint, key, plain []byte) []byte {
	block, _ := aes.NewCipher(key)
	iv := make([]byte, aes.BlockSize)
	if proto == 2 {
		_, _ = rand.Read(iv)
		ct := make([]byte, len(plain))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
		return append(iv, ct...)
	}
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
	return ct
}

func decAES(proto uint, key, ct []byte) ([]byte, bool) {
	block, _ := aes.NewCipher(key)
	var iv, body []byte
	if proto == 2 {
		if len(ct) < 2*aes.BlockSize || (len(ct)-aes.BlockSize)%aes.BlockSize != 0 {
			return nil, false
		}
		iv, body = ct[:aes.BlockSize], ct[aes.BlockSize:]
	} else {
		if len(ct) < aes.BlockSize || len(ct)%aes.BlockSize != 0 {
			return nil, false
		}
		iv, body = make([]byte, aes.BlockSize), ct
	}
	plain := make([]byte, len(body))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, body)
	return plain, true
}

func asUint(v any) uint {
	switch x := v.(type) {
	case uint64:
		return uint(x)
	case int64:
		return uint(x)
	case uint:
		return x
	case int:
		return uint(x)
	default:
		return 0
	}
}

func asBytes(v any) []byte {
	b, _ := v.([]byte)
	return b
}
