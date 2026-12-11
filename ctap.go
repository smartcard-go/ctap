// Package ctap implements FIDO CTAP1 (U2F), CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1,
// CTAP 2.2, and CTAP 2.3 over both USB CTAPHID (github.com/smartcard-go/hid)
// and ISO/IEC 7816-4 NFC/CCID (github.com/smartcard-go/iso7816 + pcsc).
package ctap

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
)

// FIDO2AID is the ISO/IEC 7816-4 FIDO/CTAP application identifier (A0 00 00 06 47 2F 00 01).
var FIDO2AID = []byte{0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01}

// Canonical CTAP version identifiers reported in authenticatorGetInfo.versions.
// Per CTAP 2.3 §6.4, no FIDO_2_2 version string was defined by the FIDO Alliance;
// CTAP 2.3 authenticators advertise FIDO_2_3.
const (
	VersionU2FV2     = "U2F_V2"
	VersionFIDO20    = "FIDO_2_0"
	VersionFIDO21Pre = "FIDO_2_1_PRE"
	VersionFIDO21    = "FIDO_2_1"
	VersionFIDO22    = "FIDO_2_2" // Deprecated: CTAP 2.3 §6.4 defines FIDO_2_3 (not FIDO_2_2).
	VersionFIDO23    = "FIDO_2_3"
)

// CTAP2 command bytes (CTAP 2.0, 2.1, 2.1-PRE, and 2.2).
const (
	CmdMakeCredential          byte = 0x01
	CmdGetAssertion            byte = 0x02
	CmdGetInfo                 byte = 0x04
	CmdClientPIN               byte = 0x06
	CmdReset                   byte = 0x07
	CmdGetNextAssertion        byte = 0x08
	CmdBioEnrollment           byte = 0x09
	CmdCredentialManagement    byte = 0x0A
	CmdSelection               byte = 0x0B
	CmdLargeBlobs              byte = 0x0C
	CmdAuthenticatorConfig     byte = 0x0D
	CmdBioEnrollmentPre        byte = 0x40 // CTAP 2.1-PRE prototype
	CmdCredentialManagementPre byte = 0x41 // CTAP 2.1-PRE prototype
)

// CTAP2 status codes (CTAP 2.0, 2.1, and 2.2 §6.5).
const (
	StatusOK                     byte = 0x00
	StatusInvalidCommand         byte = 0x01
	StatusInvalidParameter       byte = 0x02
	StatusInvalidLength          byte = 0x03
	StatusInvalidSeq             byte = 0x04
	StatusTimeout                byte = 0x05
	StatusChannelBusy            byte = 0x06
	StatusLockRequired           byte = 0x0A
	StatusInvalidChannel         byte = 0x0B
	StatusCBORUnexpectedType     byte = 0x11
	StatusInvalidCBOR            byte = 0x12
	StatusMissingParameter       byte = 0x14
	StatusLimitExceeded          byte = 0x15
	StatusFPDatabaseFull         byte = 0x17
	StatusLargeBlobStorageFull   byte = 0x18
	StatusCredentialExcluded     byte = 0x19
	StatusProcessing             byte = 0x21
	StatusInvalidCredential      byte = 0x22
	StatusUserActionPending      byte = 0x23
	StatusOperationPending       byte = 0x24
	StatusNoOperations           byte = 0x25
	StatusUnsupportedAlgorithm   byte = 0x26
	StatusOperationDenied        byte = 0x27
	StatusKeyStoreFull           byte = 0x28
	StatusUnsupportedOption      byte = 0x2B
	StatusInvalidOption          byte = 0x2C
	StatusKeepAliveCancel        byte = 0x2D
	StatusNoCredentials          byte = 0x2E
	StatusUserActionTimeout      byte = 0x2F
	StatusNotAllowed             byte = 0x30
	StatusPINInvalid             byte = 0x31
	StatusPINBlocked             byte = 0x32
	StatusPINAuthInvalid         byte = 0x33
	StatusPINAuthBlocked         byte = 0x34
	StatusPINNotSet              byte = 0x35
	StatusPINRequired            byte = 0x36
	StatusPINPolicyViolation     byte = 0x37
	StatusPINExpired             byte = 0x38
	StatusRequestTooLarge        byte = 0x39
	StatusActionTimeout          byte = 0x3A
	StatusUPRequired             byte = 0x3B
	StatusUVBlocked              byte = 0x3C
	StatusIntegrityFailure       byte = 0x3D
	StatusInvalidSubcommand      byte = 0x3E
	StatusUVInvalid              byte = 0x3F
	StatusUnauthorizedPermission byte = 0x40
	StatusOther                  byte = 0x7F
)

// StatusError is a non-zero CTAP2 status code returned by an authenticator.
type StatusError byte

// Error implements error.
func (s StatusError) Error() string {
	switch byte(s) {
	case StatusInvalidCommand:
		return "ctap: invalid command (0x01)"
	case StatusInvalidParameter:
		return "ctap: invalid parameter (0x02)"
	case StatusInvalidCBOR:
		return "ctap: invalid CBOR (0x12)"
	case StatusMissingParameter:
		return "ctap: missing parameter (0x14)"
	case StatusLimitExceeded:
		return "ctap: limit exceeded (0x15)"
	case StatusFPDatabaseFull:
		return "ctap: fingerprint database full (0x17)"
	case StatusLargeBlobStorageFull:
		return "ctap: large blob storage full (0x18)"
	case StatusCredentialExcluded:
		return "ctap: credential excluded (0x19)"
	case StatusInvalidCredential:
		return "ctap: invalid credential (0x22)"
	case StatusUnsupportedAlgorithm:
		return "ctap: unsupported algorithm (0x26)"
	case StatusOperationDenied:
		return "ctap: operation denied (0x27)"
	case StatusKeyStoreFull:
		return "ctap: key store full (0x28)"
	case StatusUnsupportedOption:
		return "ctap: unsupported option (0x2B)"
	case StatusInvalidOption:
		return "ctap: invalid option (0x2C)"
	case StatusKeepAliveCancel:
		return "ctap: operation canceled (0x2D)"
	case StatusNoCredentials:
		return "ctap: no credentials found (0x2E)"
	case StatusUserActionTimeout:
		return "ctap: user presence timeout (0x2F)"
	case StatusNotAllowed:
		return "ctap: operation not allowed (0x30)"
	case StatusPINInvalid:
		return "ctap: invalid PIN (0x31)"
	case StatusPINBlocked:
		return "ctap: PIN blocked (0x32)"
	case StatusPINAuthInvalid:
		return "ctap: PIN/UV auth token invalid (0x33)"
	case StatusPINAuthBlocked:
		return "ctap: PIN auth blocked — reinsert authenticator (0x34)"
	case StatusPINNotSet:
		return "ctap: PIN not set (0x35)"
	case StatusPINRequired:
		return "ctap: PIN required (0x36)"
	case StatusPINPolicyViolation:
		return "ctap: PIN policy violation (0x37)"
	case StatusPINExpired:
		return "ctap: PIN expired (0x38)"
	case StatusRequestTooLarge:
		return "ctap: request too large (0x39)"
	case StatusActionTimeout:
		return "ctap: action timeout (0x3A)"
	case StatusUPRequired:
		return "ctap: user presence required (0x3B)"
	case StatusUVBlocked:
		return "ctap: user verification blocked (0x3C)"
	case StatusIntegrityFailure:
		return "ctap: integrity failure (0x3D)"
	case StatusInvalidSubcommand:
		return "ctap: invalid subcommand (0x3E)"
	case StatusUVInvalid:
		return "ctap: user verification invalid (0x3F)"
	case StatusUnauthorizedPermission:
		return "ctap: unauthorized permission (0x40)"
	default:
		return fmt.Sprintf("ctap: error 0x%02X", byte(s))
	}
}

var (
	// ErrNotFound is returned when no FIDO authenticator is found or the FIDO applet is absent.
	ErrNotFound = errors.New("ctap: authenticator not found")

	// ErrUnsupported is returned when an authenticator does not support a CTAP feature or version.
	ErrUnsupported = errors.New("ctap: unsupported operation")
)

// KeepAliveStatus is reported by CTAPHID_KEEPALIVE packets while the
// authenticator is processing or waiting for user touch.
type KeepAliveStatus byte

const (
	KeepAliveProcessing KeepAliveStatus = 0x01
	KeepAliveUPNeeded   KeepAliveStatus = 0x02
)

// Transport abstracts USB CTAPHID and ISO/IEC 7816-4 NFC/CCID transports.
type Transport interface {
	// SendCBOR sends a CTAP2 command byte and optional CBOR payload, returning
	// the raw CTAP2 response (status byte followed by optional CBOR body).
	SendCBOR(ctx context.Context, cmd byte, payload []byte) ([]byte, error)

	// SendAPDU sends a raw ISO/IEC 7816-4 APDU (used for CTAP1 / FIDO U2F) and
	// returns response data + SW1||SW2.
	SendAPDU(ctx context.Context, apdu []byte) (data []byte, sw uint16, err error)

	// Wink triggers a visual/haptic blink on transports that support it (CTAPHID_WINK).
	Wink(ctx context.Context) error

	// Close closes the underlying transport if owned.
	Close() error
}

// ctapEncMode enforces canonical CTAP2 CBOR encoding per FIDO2 §6.
var ctapEncMode = mustCTAPEncMode()

func mustCTAPEncMode() cbor.EncMode {
	m, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return m
}

// Client is a FIDO CTAP1 / CTAP2 (2.0, 2.1-PRE, 2.1, 2.2) client over a [Transport].
type Client struct {
	tr         Transport
	cachedInfo *AuthenticatorInfo
}

// New creates a CTAP [Client] over tr.
func New(tr Transport) *Client {
	return &Client{tr: tr}
}

// Close closes the underlying transport.
func (c *Client) Close() error {
	if c.tr == nil {
		return nil
	}
	return c.tr.Close()
}

// Wink triggers a visual blink on CTAPHID authenticators (or falls back to
// CTAP 2.1 authenticatorSelection when Wink is unsupported).
func (c *Client) Wink(ctx context.Context) error {
	if err := c.tr.Wink(ctx); err != nil {
		if errors.Is(err, ErrUnsupported) {
			return c.Selection(ctx)
		}
		return err
	}
	return nil
}

func (c *Client) callCBOR(ctx context.Context, cmd byte, req any, respDst any) error {
	var payload []byte
	if req != nil {
		var err error
		payload, err = ctapEncMode.Marshal(req)
		if err != nil {
			return fmt.Errorf("ctap: marshal 0x%02X: %w", cmd, err)
		}
	}
	raw, err := c.tr.SendCBOR(ctx, cmd, payload)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return fmt.Errorf("ctap: empty response to command 0x%02X", cmd)
	}
	if raw[0] != StatusOK {
		return StatusError(raw[0])
	}
	if respDst != nil && len(raw) > 1 {
		if err := cbor.Unmarshal(raw[1:], respDst); err != nil {
			return fmt.Errorf("ctap: unmarshal 0x%02X response: %w", cmd, err)
		}
	}
	return nil
}

func (c *Client) info(ctx context.Context) (*AuthenticatorInfo, error) {
	if c.cachedInfo != nil {
		return c.cachedInfo, nil
	}
	return c.GetInfo(ctx)
}

func hasVersion(versions []string, target string) bool {
	return slices.Contains(versions, target)
}
