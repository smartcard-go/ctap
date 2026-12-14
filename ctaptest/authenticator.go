// Package ctaptest provides a complete in-memory FIDO CTAP1 (U2F) + CTAP 2.0 +
// CTAP 2.1-PRE + CTAP 2.1 + CTAP 2.2 virtual authenticator for hardware-free
// testing over both USB CTAPHID (via hidtest) and ISO/IEC 7816-4 (via pcsctest).
package ctaptest

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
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
	rpID              string
	rpName            string
	rpIDHash          []byte
	userID            []byte
	userName          string
	displayName       string
	credID            []byte
	alg               int
	ecdsaPriv         *ecdsa.PrivateKey
	edPriv            ed25519.PrivateKey
	mldsaPriv         *mldsa.PrivateKey
	signCount         uint32
	hmacSecret        []byte
	credProtect       uint
	largeBlobKey      []byte
	credBlob          []byte
	thirdPartyPayment bool
}

type u2fKey struct {
	appHash []byte
	priv    *ecdsa.PrivateKey
	counter uint32
}

// Authenticator is an in-memory FIDO authenticator supporting CTAP 1.0 (U2F),
// CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1, CTAP 2.2, and CTAP 2.3.
type Authenticator struct {
	mu              sync.Mutex
	versions        []string
	aaguid          []byte
	firmwareVersion uint
	kaKey           *ecdh.PrivateKey
	attCert         *x509.Certificate
	attKey          *ecdsa.PrivateKey
	selfAttest      bool

	pin               []byte
	pinRetries        int
	uvRetries         int
	uvCountSincePIN   uint
	uvEnabled         bool
	minPINLen         uint
	maxPINLen         uint
	minPINLenRPIDs    []string
	forcePINChange    bool
	alwaysUV          bool
	enterpriseAttest  bool
	pinComplexity     bool
	pinComplexityURL  []byte
	longTouchForReset bool
	pinToken          []byte
	pinTokenProto     uint
	persistentToken   []byte
	deviceID          [16]byte
	credStoreState    [16]byte
	creds             []*storedCred
	u2fKeys           map[string]*u2fKey
	bioTemplates      []ctap.BioTemplate
	nextTemplateID    byte
	largeBlob         []byte
	winkCount         int
	selectCount       int
	lockCount         int
	emitKeepAlive     bool
	usePreviewOpcodes bool

	// NFC keep-alive simulation (SW=9100 before SW=9000).
	nfcKeepAliveCount int
	nfcKeepAliveLeft  int
	nfcPendingResp    []byte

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

// New returns a virtual CTAP 1.0 / 2.0 / 2.1 / 2.3 authenticator with one
// pre-seeded discoverable credential (github.com/alice) and valid empty large-blob storage.
func New() *Authenticator {
	aaguid := []byte{0x2f, 0xc0, 0x57, 0x9f, 0x81, 0x13, 0x47, 0xea, 0xb1, 0x16, 0xbb, 0x5a, 0x8d, 0xb9, 0x20, 0x2a}
	aaguidASN1, _ := asn1.Marshal(aaguid)
	ka, _ := ecdh.P256().GenerateKey(rand.Reader)
	attKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	attTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ctaptest Attestation", OrganizationalUnit: []string{"Authenticator Attestation"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4},
			Value: aaguidASN1,
		}},
	}
	attDER, _ := x509.CreateCertificate(rand.Reader, attTmpl, attTmpl, &attKey.PublicKey, attKey)
	attCert, _ := x509.ParseCertificate(attDER)

	emptyBlob, _ := cbor.Marshal([]any{})
	sum := sha256.Sum256(emptyBlob)
	initBlob := append(emptyBlob, sum[:16]...)

	seedKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rpHash := sha256.Sum256([]byte("github.com"))

	ppuat := make([]byte, 32)
	_, _ = rand.Read(ppuat)
	var devID, storeState [16]byte
	_, _ = rand.Read(devID[:])
	_, _ = rand.Read(storeState[:])
	seedHMAC := make([]byte, 32)
	_, _ = rand.Read(seedHMAC)
	seedLBK := make([]byte, 32)
	_, _ = rand.Read(seedLBK)

	return &Authenticator{
		versions:         []string{ctap.VersionU2FV2, ctap.VersionFIDO20, ctap.VersionFIDO21Pre, ctap.VersionFIDO21, ctap.VersionFIDO23},
		aaguid:           aaguid,
		firmwareVersion:  0x050800,
		kaKey:            ka,
		attCert:          attCert,
		attKey:           attKey,
		pinRetries:       8,
		uvRetries:        3,
		minPINLen:        4,
		maxPINLen:        63,
		pinComplexityURL: []byte("https://yubi.co/pin"),
		persistentToken:  ppuat,
		deviceID:         devID,
		credStoreState:   storeState,
		nextCID:          0x00010001,
		nextTemplateID:   1,
		u2fKeys:          map[string]*u2fKey{},
		largeBlob:        initBlob,
		emitKeepAlive:    true,
		creds: []*storedCred{{
			rpID:         "github.com",
			rpName:       "GitHub",
			rpIDHash:     bytes.Clone(rpHash[:]),
			userID:       []byte{0x01, 0x02, 0x03, 0x04},
			userName:     "alice",
			displayName:  "Alice",
			credID:       []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02},
			alg:          ctap.COSEAlgES256,
			ecdsaPriv:    seedKey,
			hmacSecret:   seedHMAC,
			credProtect:  1,
			largeBlobKey: seedLBK,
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
		if v == ctap.VersionFIDO21 || v == ctap.VersionFIDO22 || v == ctap.VersionFIDO23 {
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

// SetLongTouchForReset configures whether GetInfo reports longTouchForReset.
func (a *Authenticator) SetLongTouchForReset(v bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.longTouchForReset = v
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

// LockCount returns how many times CTAPHID_LOCK was called.
func (a *Authenticator) LockCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lockCount
}

// SetUVEnabled configures whether built-in user verification (options.uv) is active.
func (a *Authenticator) SetUVEnabled(v bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.uvEnabled = v
}

// SetSelfAttestation configures whether packed MakeCredential uses self-attestation instead of x5c.
func (a *Authenticator) SetSelfAttestation(v bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.selfAttest = v
}

// SetNFCKeepAliveCount configures how many SW=9100 keep-alive responses ISO7816Responder
// emits before returning SW=9000 for CTAP2 CBOR commands.
func (a *Authenticator) SetNFCKeepAliveCount(n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nfcKeepAliveCount = n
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

		case 0x84: // CTAPHID_LOCK
			a.lockCount++
			return frameHID(cid, 0x84, nil), nil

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
			resp := a.handleCBOR(cmd.Data)
			if a.nfcKeepAliveCount > 0 {
				a.nfcKeepAliveLeft = a.nfcKeepAliveCount - 1
				a.nfcPendingResp = resp
				return []byte{byte(ctap.KeepAliveUPNeeded), 0x91, 0x00}, nil
			}
			return append(resp, 0x90, 0x00), nil
		}
		if cmd.CLA == 0x80 && cmd.INS == 0x11 {
			if cmd.P1 == 0x11 {
				a.nfcKeepAliveLeft = 0
				a.nfcPendingResp = nil
				return []byte{ctap.StatusKeepAliveCancel, 0x90, 0x00}, nil
			}
			if a.nfcKeepAliveLeft > 0 {
				a.nfcKeepAliveLeft--
				return []byte{byte(ctap.KeepAliveUPNeeded), 0x91, 0x00}, nil
			}
			if a.nfcPendingResp != nil {
				resp := a.nfcPendingResp
				a.nfcPendingResp = nil
				return append(resp, 0x90, 0x00), nil
			}
			return []byte{0x6F, 0x00}, nil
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
		a.uvCountSincePIN = 0
		a.creds = nil
		a.bioTemplates = nil
		a.longTouchForReset = false
		_, _ = rand.Read(a.persistentToken)
		_, _ = rand.Read(a.deviceID[:])
		_, _ = rand.Read(a.credStoreState[:])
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
	uvOn := a.uvEnabled || len(a.bioTemplates) > 0
	opts := map[string]bool{
		"rk":                    true,
		"up":                    true,
		"clientPin":             len(a.pin) > 0,
		"pinUvAuthToken":        true,
		"persistentUvAuthToken": true,
		"alwaysUv":              a.alwaysUV,
		"authnrCfg":             true,
		"setMinPINLength":       true,
		"largeBlobs":            true,
		"ep":                    a.enterpriseAttest,
		"uv":                    uvOn,
	}
	if a.usePreviewOpcodes {
		opts["credentialMgmtPreview"] = true
		opts["userVerificationMgmtPreview"] = len(a.bioTemplates) > 0
	} else {
		opts["credMgmt"] = true
		opts["bioEnroll"] = len(a.bioTemplates) > 0
	}
	m := map[int]any{
		1:  a.versions,
		2:  []string{"credProtect", "credBlob", "hmac-secret", "hmac-secret-mc", "largeBlobKey", "minPinLength", "pinComplexityPolicy", "thirdPartyPayment"},
		3:  a.aaguid,
		4:  opts,
		5:  uint(6144),
		6:  []uint{2, 1},
		7:  uint(8),
		8:  uint(128),
		9:  []string{"usb", "nfc", "smart-card"},
		10: []map[string]any{
			{"type": "public-key", "alg": ctap.COSEAlgES256},
			{"type": "public-key", "alg": ctap.COSEAlgEdDSA},
			{"type": "public-key", "alg": ctap.COSEAlgES384},
			{"type": "public-key", "alg": ctap.COSEAlgMLDSA44},
			{"type": "public-key", "alg": ctap.COSEAlgMLDSA65},
			{"type": "public-key", "alg": ctap.COSEAlgMLDSA87},
		},
		11: uint(2048),
		12: a.forcePINChange,
		13: a.minPINLen,
		14: a.firmwareVersion,
		15: uint(32),
		16: uint(16),
		19: map[string]uint{"FIPS-CMVP-2": 2},
		20: rem,
		22: []string{"packed", "fido-u2f", "compound", "none"},
		23: a.uvCountSincePIN,
		24: a.longTouchForReset,
		26: []string{"usb", "nfc"},
		27: a.pinComplexity,
		28: a.pinComplexityURL,
		29: a.maxPINLen,
		31: []uint{
			ctap.ConfigCmdEnableEnterpriseAttestation,
			ctap.ConfigCmdToggleAlwaysUV,
			ctap.ConfigCmdSetMinPINLength,
			ctap.ConfigCmdEnableLongTouchForReset,
		},
	}
	if encID := encryptPPUATField(a.persistentToken, a.deviceID[:], "encIdentifier"); encID != nil {
		m[25] = encID
	}
	if encState := encryptPPUATField(a.persistentToken, a.credStoreState[:], "encCredStoreState"); encState != nil {
		m[30] = encState
	}
	return ctap.StatusOK, m
}

func (a *Authenticator) doMakeCredential(payload []byte) (byte, any) {
	var req map[int]any
	if err := cbor.Unmarshal(payload, &req); err != nil {
		return ctap.StatusInvalidCBOR, nil
	}
	clientDataHash := asBytes(req[1])
	rpMap, _ := req[2].(map[any]any)
	userMap, _ := req[3].(map[any]any)
	rpID, _ := rpMap["id"].(string)
	rpName, _ := rpMap["name"].(string)
	userID := asBytes(userMap["id"])
	userName, _ := userMap["name"].(string)
	displayName, _ := userMap["displayName"].(string)

	// Negotiate COSE algorithm from pubKeyCredParams (key 4).
	alg := ctap.COSEAlgES256
	if rawParams, ok := req[4].([]any); ok && len(rawParams) > 0 {
		matchedAlg := false
		for _, item := range rawParams {
			pm, ok := item.(map[any]any)
			if !ok {
				continue
			}
			cand := asInt(pm["alg"])
			if isSupportedTestAlg(cand) {
				alg = cand
				matchedAlg = true
				break
			}
		}
		if !matchedAlg {
			return ctap.StatusUnsupportedAlgorithm, nil
		}
	}

	rpHash := sha256.Sum256([]byte(rpID))
	credID := make([]byte, 16)
	_, _ = rand.Read(credID)

	extIn, _ := req[6].(map[any]any)
	extOut := map[string]any{}

	var hmacKey []byte
	if v, ok := extIn["hmac-secret"].(bool); ok && v {
		hmacKey = make([]byte, 32)
		_, _ = rand.Read(hmacKey)
		extOut["hmac-secret"] = true
	}
	if mcParam, ok := extIn["hmac-secret-mc"].(map[any]any); ok {
		hmacKey = make([]byte, 32)
		_, _ = rand.Read(hmacKey)
		encOut, status := a.evalHMACSecret(hmacKey, mcParam)
		if status != ctap.StatusOK {
			return status, nil
		}
		extOut["hmac-secret-mc"] = encOut
	}
	credProtect := uint(1)
	if v := asUint(extIn["credProtect"]); v >= 1 && v <= 3 {
		credProtect = v
		extOut["credProtect"] = credProtect
	}
	var largeBlobKey []byte
	if v, ok := extIn["largeBlobKey"].(bool); ok && v {
		largeBlobKey = make([]byte, 32)
		_, _ = rand.Read(largeBlobKey)
	}
	var credBlob []byte
	if b, ok := extIn["credBlob"].([]byte); ok && len(b) > 0 {
		if len(b) > 32 {
			return ctap.StatusRequestTooLarge, nil
		}
		credBlob = bytes.Clone(b)
		extOut["credBlob"] = true
	}
	if v, ok := extIn["minPinLength"].(bool); ok && v {
		extOut["minPinLength"] = a.minPINLen
	}
	thirdPartyPayment := false
	if v, ok := extIn["thirdPartyPayment"].(bool); ok && v {
		thirdPartyPayment = true
		extOut["thirdPartyPayment"] = true
	}
	if v, ok := extIn["pinComplexityPolicy"].(bool); ok && v {
		extOut["pinComplexityPolicy"] = a.pinComplexity
	}

	cr := &storedCred{
		rpID:              rpID,
		rpName:            rpName,
		rpIDHash:          bytes.Clone(rpHash[:]),
		userID:            userID,
		userName:          userName,
		displayName:       displayName,
		credID:            credID,
		alg:               alg,
		signCount:         1,
		hmacSecret:        hmacKey,
		credProtect:       credProtect,
		largeBlobKey:      largeBlobKey,
		credBlob:          credBlob,
		thirdPartyPayment: thirdPartyPayment,
	}
	if err := cr.generateKey(); err != nil {
		return ctap.StatusUnsupportedAlgorithm, nil
	}
	a.creds = append(a.creds, cr)
	_, _ = rand.Read(a.credStoreState[:])

	// Pick attestation format honoring CTAP 2.2/2.3 attestationFormatsPreference (0x0B).
	attFmt := "packed"
	if prefRaw, ok := req[11].([]any); ok && len(prefRaw) > 0 {
		for _, item := range prefRaw {
			s, _ := item.(string)
			if s == "packed" || s == "fido-u2f" || s == "compound" || s == "none" {
				attFmt = s
				break
			}
		}
	}

	flags := ctap.FlagUP | ctap.FlagAT
	if pinAuth := asBytes(req[8]); len(pinAuth) > 0 {
		proto := asUint(req[9])
		if proto == 0 {
			proto = a.pinTokenProto
		}
		if !checkMAC(proto, a.pinToken, clientDataHash, pinAuth) {
			return ctap.StatusPINAuthInvalid, nil
		}
		flags |= ctap.FlagUV
	}
	if len(extOut) > 0 {
		flags |= ctap.FlagED
	}

	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	authData.Write([]byte{0, 0, 0, 1})
	authData.Write(a.aaguid)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(credID)))
	authData.Write(l[:])
	authData.Write(credID)

	coseKeyBytes, _ := cbor.Marshal(cr.cosePublicKeyMap())
	authData.Write(coseKeyBytes)

	if len(extOut) > 0 {
		extBytes, _ := cbor.Marshal(extOut)
		authData.Write(extBytes)
	}

	signed := append(bytes.Clone(authData.Bytes()), clientDataHash...)
	digestAtt := sha256.Sum256(signed)
	attSig, _ := ecdsa.SignASN1(rand.Reader, a.attKey, digestAtt[:])

	var attStmt any
	switch attFmt {
	case "none":
		attStmt = map[string]any{}
	case "fido-u2f":
		if cr.ecdsaPriv != nil && cr.ecdsaPriv.Curve == elliptic.P256() {
			x := make([]byte, 32)
			y := make([]byte, 32)
			cr.ecdsaPriv.PublicKey.X.FillBytes(x)
			cr.ecdsaPriv.PublicKey.Y.FillBytes(y)
			var u2fToSign bytes.Buffer
			u2fToSign.WriteByte(0x00)
			u2fToSign.Write(rpHash[:])
			u2fToSign.Write(clientDataHash)
			u2fToSign.Write(credID)
			u2fToSign.WriteByte(0x04)
			u2fToSign.Write(x)
			u2fToSign.Write(y)
			u2fDigest := sha256.Sum256(u2fToSign.Bytes())
			u2fSig, _ := ecdsa.SignASN1(rand.Reader, a.attKey, u2fDigest[:])
			attStmt = map[string]any{"x5c": [][]byte{a.attCert.Raw}, "sig": u2fSig}
		} else {
			attFmt = "packed"
			attStmt = map[string]any{"alg": ctap.COSEAlgES256, "x5c": [][]byte{a.attCert.Raw}, "sig": attSig}
		}
	case "compound":
		selfSig, _ := cr.sign(signed)
		attStmt = []map[string]any{
			{"fmt": "packed", "attStmt": map[string]any{"alg": ctap.COSEAlgES256, "x5c": [][]byte{a.attCert.Raw}, "sig": attSig}},
			{"fmt": "packed", "attStmt": map[string]any{"alg": cr.alg, "sig": selfSig}},
		}
	default: // "packed"
		if a.selfAttest {
			selfSig, _ := cr.sign(signed)
			attStmt = map[string]any{"alg": cr.alg, "sig": selfSig}
		} else {
			attStmt = map[string]any{"alg": ctap.COSEAlgES256, "x5c": [][]byte{a.attCert.Raw}, "sig": attSig}
		}
	}

	resp := map[int]any{
		1: attFmt,
		2: authData.Bytes(),
		3: attStmt,
	}
	if len(largeBlobKey) > 0 {
		resp[5] = largeBlobKey
	}
	return ctap.StatusOK, resp
}

func (a *Authenticator) doGetAssertion(payload []byte) (byte, any) {
	var req map[int]any
	if err := cbor.Unmarshal(payload, &req); err != nil {
		return ctap.StatusInvalidCBOR, nil
	}
	rpID, _ := req[1].(string)
	clientDataHash := asBytes(req[2])

	var allowSet map[string]bool
	if allowRaw, ok := req[3].([]any); ok && len(allowRaw) > 0 {
		allowSet = make(map[string]bool, len(allowRaw))
		for _, item := range allowRaw {
			if m, ok := item.(map[any]any); ok {
				if id := asBytes(m["id"]); len(id) > 0 {
					allowSet[string(id)] = true
				}
			}
		}
	}

	var matched *storedCred
	for _, cr := range a.creds {
		if cr.rpID != rpID {
			continue
		}
		if allowSet != nil && !allowSet[string(cr.credID)] {
			continue
		}
		matched = cr
		break
	}
	if matched == nil {
		return ctap.StatusNoCredentials, nil
	}
	matched.signCount++

	extIn, _ := req[4].(map[any]any)
	extOut := map[string]any{}
	if hsParam, ok := extIn["hmac-secret"].(map[any]any); ok {
		if len(matched.hmacSecret) == 0 {
			return ctap.StatusInvalidOption, nil
		}
		encOut, status := a.evalHMACSecret(matched.hmacSecret, hsParam)
		if status != ctap.StatusOK {
			return status, nil
		}
		extOut["hmac-secret"] = encOut
	}
	if v, ok := extIn["credBlob"].(bool); ok && v && len(matched.credBlob) > 0 {
		extOut["credBlob"] = matched.credBlob
	}

	flags := ctap.FlagUP
	if pinAuth := asBytes(req[6]); len(pinAuth) > 0 {
		proto := asUint(req[7])
		if proto == 0 {
			proto = a.pinTokenProto
		}
		if !checkMAC(proto, a.pinToken, clientDataHash, pinAuth) {
			return ctap.StatusPINAuthInvalid, nil
		}
		flags |= ctap.FlagUV
	}
	if len(extOut) > 0 {
		flags |= ctap.FlagED
	}

	var authData bytes.Buffer
	authData.Write(matched.rpIDHash)
	authData.WriteByte(flags)
	var ctr [4]byte
	binary.BigEndian.PutUint32(ctr[:], matched.signCount)
	authData.Write(ctr[:])
	if len(extOut) > 0 {
		extBytes, _ := cbor.Marshal(extOut)
		authData.Write(extBytes)
	}

	msg := append(bytes.Clone(authData.Bytes()), clientDataHash...)
	sig, err := matched.sign(msg)
	if err != nil {
		return ctap.StatusOther, nil
	}

	resp := map[int]any{
		1: map[string]any{"type": "public-key", "id": matched.credID},
		2: authData.Bytes(),
		3: sig,
		4: map[string]any{"id": matched.userID, "name": matched.userName, "displayName": matched.displayName},
		5: uint(1),
	}
	if len(matched.largeBlobKey) > 0 {
		resp[7] = matched.largeBlobKey
	}
	return ctap.StatusOK, resp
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
		a.uvCountSincePIN = 0
		if subCmd == 0x09 && asUint(req[9]) == uint(ctap.PermPersistentCredMgmtReadOnly) {
			if proto != 2 {
				return ctap.StatusInvalidParameter, nil
			}
			return ctap.StatusOK, map[int]any{2: encAES(proto, ak, a.persistentToken)}
		}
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
		a.uvCountSincePIN++
		if asUint(req[9]) == uint(ctap.PermPersistentCredMgmtReadOnly) {
			if proto != 2 {
				return ctap.StatusInvalidParameter, nil
			}
			return ctap.StatusOK, map[int]any{2: encAES(proto, ak, a.persistentToken)}
		}
		tok := make([]byte, 32)
		_, _ = rand.Read(tok)
		a.pinToken = tok
		a.pinTokenProto = proto
		return ctap.StatusOK, map[int]any{2: encAES(proto, ak, tok)}
	}
	return ctap.StatusUnsupportedOption, nil
}

func (a *Authenticator) checkCredMgmtAuth(req map[int]any, subCmd byte, writeOp bool) byte {
	proto := asUint(req[3])
	gotMAC := asBytes(req[4])
	if len(gotMAC) == 0 {
		return ctap.StatusPINRequired
	}
	msg := []byte{subCmd}
	if subParams, ok := req[2]; ok && subParams != nil {
		encMode, _ := cbor.CTAP2EncOptions().EncMode()
		b, err := encMode.Marshal(subParams)
		if err != nil {
			return ctap.StatusInvalidCBOR
		}
		msg = append(msg, b...)
	}
	if checkMAC(proto, a.pinToken, msg, gotMAC) {
		return ctap.StatusOK
	}
	if proto == 2 && checkMAC(2, a.persistentToken, msg, gotMAC) {
		if writeOp {
			return ctap.StatusUnauthorizedPermission
		}
		return ctap.StatusOK
	}
	return ctap.StatusPINAuthInvalid
}

func (a *Authenticator) doCredMgmt(payload []byte) (byte, any) {
	var req map[int]any
	if err := cbor.Unmarshal(payload, &req); err != nil {
		return ctap.StatusInvalidCBOR, nil
	}
	switch asUint(req[1]) {
	case 0x01:
		if st := a.checkCredMgmtAuth(req, 0x01, false); st != ctap.StatusOK {
			return st, nil
		}
		return ctap.StatusOK, map[int]any{1: uint(len(a.creds)), 2: uint(100 - len(a.creds))}
	case 0x02:
		if st := a.checkCredMgmtAuth(req, 0x02, false); st != ctap.StatusOK {
			return st, nil
		}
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
		if st := a.checkCredMgmtAuth(req, 0x04, false); st != ctap.StatusOK {
			return st, nil
		}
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
		if st := a.checkCredMgmtAuth(req, 0x06, true); st != ctap.StatusOK {
			return st, nil
		}
		sub, _ := req[2].(map[any]any)
		desc, _ := sub[uint64(2)].(map[any]any)
		id := asBytes(desc["id"])
		for i, cr := range a.creds {
			if bytes.Equal(cr.credID, id) {
				a.creds = append(a.creds[:i], a.creds[i+1:]...)
				_, _ = rand.Read(a.credStoreState[:])
				return ctap.StatusOK, nil
			}
		}
		return ctap.StatusNoCredentials, nil
	case 0x07: // updateUserInformation
		if st := a.checkCredMgmtAuth(req, 0x07, true); st != ctap.StatusOK {
			return st, nil
		}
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
				_, _ = rand.Read(a.credStoreState[:])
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
	case ctap.ConfigCmdEnableEnterpriseAttestation:
		a.enterpriseAttest = true
		return ctap.StatusOK, nil
	case ctap.ConfigCmdToggleAlwaysUV:
		a.alwaysUV = !a.alwaysUV
		return ctap.StatusOK, nil
	case ctap.ConfigCmdSetMinPINLength:
		if sub, ok := req[2].(map[any]any); ok {
			if v, ok := sub[uint64(1)]; ok {
				a.minPINLen = asUint(v)
			}
			if rawIDs, ok := sub[uint64(2)].([]any); ok {
				a.minPINLenRPIDs = nil
				for _, item := range rawIDs {
					if s, ok := item.(string); ok {
						a.minPINLenRPIDs = append(a.minPINLenRPIDs, s)
					}
				}
			}
			if v, ok := sub[uint64(3)].(bool); ok {
				a.forcePINChange = v
			}
			if v, ok := sub[uint64(4)].(bool); ok {
				a.pinComplexity = v
			}
		}
		return ctap.StatusOK, nil
	case ctap.ConfigCmdEnableLongTouchForReset:
		a.longTouchForReset = true
		return ctap.StatusOK, nil
	}
	return ctap.StatusInvalidSubcommand, nil
}

func (a *Authenticator) evalHMACSecret(credSecret []byte, param map[any]any) ([]byte, byte) {
	proto := asUint(param[uint64(4)])
	if proto == 0 {
		proto = 1
	}
	hk, ak, ok := deriveKeys(a.kaKey, proto, param[uint64(1)])
	if !ok {
		return nil, ctap.StatusInvalidParameter
	}
	saltEnc := asBytes(param[uint64(2)])
	saltAuth := asBytes(param[uint64(3)])
	if !checkMAC(proto, hk, saltEnc, saltAuth) {
		return nil, ctap.StatusPINAuthInvalid
	}
	salts, ok := decAES(proto, ak, saltEnc)
	if !ok || (len(salts) != 32 && len(salts) != 64) {
		return nil, ctap.StatusInvalidLength
	}
	var out []byte
	for off := 0; off < len(salts); off += 32 {
		m := hmac.New(sha256.New, credSecret)
		m.Write(salts[off : off+32])
		out = append(out, m.Sum(nil)...)
	}
	return encAES(proto, ak, out), ctap.StatusOK
}

func encryptPPUATField(ppuat, plain16 []byte, info string) []byte {
	if len(ppuat) == 0 || len(plain16) != aes.BlockSize {
		return nil
	}
	salt := make([]byte, 32)
	key, err := hkdf.Key(sha256.New, ppuat, salt, info, 16)
	if err != nil {
		return nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	iv := make([]byte, aes.BlockSize)
	_, _ = rand.Read(iv)
	ct := make([]byte, aes.BlockSize)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain16)
	return append(iv, ct...)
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

// MinPINLenRPIDs returns the configured minPinLengthRPIDs stored by authenticatorConfig.
func (a *Authenticator) MinPINLenRPIDs() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.minPINLenRPIDs...)
}

func credEntry(cr *storedCred, total uint, withTotal bool) map[int]any {
	cp := cr.credProtect
	if cp == 0 {
		cp = 1
	}
	m := map[int]any{
		6:  map[string]any{"id": cr.userID, "name": cr.userName, "displayName": cr.displayName},
		7:  map[string]any{"type": "public-key", "id": cr.credID},
		10: cp,
	}
	if pk := cr.cosePublicKeyMap(); pk != nil {
		m[8] = pk
	}
	if len(cr.largeBlobKey) > 0 {
		m[11] = cr.largeBlobKey
	}
	if cr.thirdPartyPayment {
		m[12] = true
	}
	if withTotal {
		m[9] = total
	}
	return m
}

func isSupportedTestAlg(alg int) bool {
	switch alg {
	case ctap.COSEAlgES256, ctap.COSEAlgESP256,
		ctap.COSEAlgES384, ctap.COSEAlgESP384,
		ctap.COSEAlgES512, ctap.COSEAlgESP512,
		ctap.COSEAlgEdDSA, ctap.COSEAlgEd25519,
		ctap.COSEAlgMLDSA44, ctap.COSEAlgMLDSA65, ctap.COSEAlgMLDSA87:
		return true
	default:
		return false
	}
}

func (cr *storedCred) generateKey() error {
	var err error
	switch cr.alg {
	case ctap.COSEAlgES256, ctap.COSEAlgESP256:
		cr.ecdsaPriv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case ctap.COSEAlgES384, ctap.COSEAlgESP384:
		cr.ecdsaPriv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case ctap.COSEAlgES512, ctap.COSEAlgESP512:
		cr.ecdsaPriv, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case ctap.COSEAlgEdDSA, ctap.COSEAlgEd25519:
		_, cr.edPriv, err = ed25519.GenerateKey(rand.Reader)
	case ctap.COSEAlgMLDSA44:
		cr.mldsaPriv, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case ctap.COSEAlgMLDSA65:
		cr.mldsaPriv, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case ctap.COSEAlgMLDSA87:
		cr.mldsaPriv, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		cr.alg = ctap.COSEAlgES256
		cr.ecdsaPriv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return err
}

func (cr *storedCred) cosePublicKeyMap() map[int]any {
	switch {
	case cr.ecdsaPriv != nil:
		var crv, coordLen int
		switch cr.ecdsaPriv.Curve {
		case elliptic.P256():
			crv, coordLen = ctap.COSECurveP256, 32
		case elliptic.P384():
			crv, coordLen = ctap.COSECurveP384, 48
		case elliptic.P521():
			crv, coordLen = ctap.COSECurveP521, 66
		default:
			return nil
		}
		x := make([]byte, coordLen)
		y := make([]byte, coordLen)
		cr.ecdsaPriv.PublicKey.X.FillBytes(x)
		cr.ecdsaPriv.PublicKey.Y.FillBytes(y)
		alg := cr.alg
		if alg == 0 {
			alg = ctap.COSEAlgES256
		}
		return map[int]any{
			1:  ctap.COSEKeyTypeEC2,
			3:  alg,
			-1: crv,
			-2: x,
			-3: y,
		}
	case len(cr.edPriv) == ed25519.PrivateKeySize:
		pub := cr.edPriv.Public().(ed25519.PublicKey)
		return map[int]any{
			1:  ctap.COSEKeyTypeOKP,
			3:  cr.alg,
			-1: ctap.COSECurveEd25519,
			-2: bytes.Clone(pub),
		}
	case cr.mldsaPriv != nil:
		return map[int]any{
			1:  ctap.COSEKeyTypeAKP,
			3:  cr.alg,
			-1: cr.mldsaPriv.PublicKey().Bytes(),
		}
	default:
		return nil
	}
}

func (cr *storedCred) sign(msg []byte) ([]byte, error) {
	switch {
	case cr.ecdsaPriv != nil:
		var digest []byte
		switch cr.alg {
		case ctap.COSEAlgES384, ctap.COSEAlgESP384:
			h := sha512.Sum384(msg)
			digest = h[:]
		case ctap.COSEAlgES512, ctap.COSEAlgESP512:
			h := sha512.Sum512(msg)
			digest = h[:]
		default:
			h := sha256.Sum256(msg)
			digest = h[:]
		}
		return ecdsa.SignASN1(rand.Reader, cr.ecdsaPriv, digest)
	case len(cr.edPriv) == ed25519.PrivateKeySize:
		return ed25519.Sign(cr.edPriv, msg), nil
	case cr.mldsaPriv != nil:
		return cr.mldsaPriv.Sign(rand.Reader, msg, crypto.Hash(0))
	default:
		return nil, ctap.StatusError(ctap.StatusOther)
	}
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

func asInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case uint64:
		return int(x)
	case uint:
		return int(x)
	default:
		return 0
	}
}

func asBytes(v any) []byte {
	b, _ := v.([]byte)
	return b
}
