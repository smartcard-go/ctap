package ctap

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/fxamacker/cbor/v2"
)

// AuthenticatorInfo holds the complete response of authenticatorGetInfo (0x04),
// covering CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1, CTAP 2.2, and CTAP 2.3 fields (keys 1..31).
type AuthenticatorInfo struct {
	Versions                      []string          `cbor:"1,keyasint,omitempty" json:"versions"`
	Extensions                    []string          `cbor:"2,keyasint,omitempty" json:"extensions,omitempty"`
	AAGUID                        []byte            `cbor:"3,keyasint,omitempty" json:"aaguid"`
	Options                       map[string]bool   `cbor:"4,keyasint,omitempty" json:"options,omitempty"`
	MaxMsgSize                    uint              `cbor:"5,keyasint,omitempty" json:"max_msg_size,omitempty"`
	PinUvAuthProtocols            []uint            `cbor:"6,keyasint,omitempty" json:"pin_uv_auth_protocols,omitempty"`
	MaxCredentialCountInList      uint              `cbor:"7,keyasint,omitempty" json:"max_credential_count_in_list,omitempty"`
	MaxCredentialIDLength         uint              `cbor:"8,keyasint,omitempty" json:"max_credential_id_length,omitempty"`
	Transports                    []string          `cbor:"9,keyasint,omitempty" json:"transports,omitempty"`
	Algorithms                    []PubKeyCredParam `cbor:"10,keyasint,omitempty" json:"algorithms,omitempty"`
	MaxSerializedLargeBlobArray   uint              `cbor:"11,keyasint,omitempty" json:"max_serialized_large_blob_array,omitempty"`
	ForcePINChange                bool              `cbor:"12,keyasint,omitempty" json:"force_pin_change,omitempty"`
	MinPINLength                  uint              `cbor:"13,keyasint,omitempty" json:"min_pin_length,omitempty"`
	FirmwareVersion               uint              `cbor:"14,keyasint,omitempty" json:"firmware_version,omitempty"`
	MaxCredBlobLength             uint              `cbor:"15,keyasint,omitempty" json:"max_cred_blob_length,omitempty"`
	MaxRPIDsForSetMinPINLength    uint              `cbor:"16,keyasint,omitempty" json:"max_rpids_for_set_min_pin_length,omitempty"`
	PreferredPlatformUVAttempts   uint              `cbor:"17,keyasint,omitempty" json:"preferred_platform_uv_attempts,omitempty"`
	UVModality                    uint              `cbor:"18,keyasint,omitempty" json:"uv_modality,omitempty"`
	Certifications                map[string]uint   `cbor:"19,keyasint,omitempty" json:"certifications,omitempty"`
	RemainingDiscoverableCreds    *uint             `cbor:"20,keyasint,omitempty" json:"remaining_discoverable_credentials,omitempty"`
	VendorPrototypeConfigCommands []uint            `cbor:"21,keyasint,omitempty" json:"vendor_prototype_config_commands,omitempty"`
	// CTAP 2.2 / 2.3 fields (keys 22..31).
	AttestationFormats          []string `cbor:"22,keyasint,omitempty" json:"attestation_formats,omitempty"`
	UVCountSinceLastPinEntry    *uint    `cbor:"23,keyasint,omitempty" json:"uv_count_since_last_pin_entry,omitempty"`
	LongTouchForReset           bool     `cbor:"24,keyasint,omitempty" json:"long_touch_for_reset,omitempty"`
	EncIdentifier               []byte   `cbor:"25,keyasint,omitempty" json:"enc_identifier,omitempty"`
	TransportsForReset          []string `cbor:"26,keyasint,omitempty" json:"transports_for_reset,omitempty"`
	PINComplexityPolicy         *bool    `cbor:"27,keyasint,omitempty" json:"pin_complexity_policy,omitempty"`
	PINComplexityPolicyURL      []byte   `cbor:"28,keyasint,omitempty" json:"pin_complexity_policy_url,omitempty"`
	MaxPINLength                uint     `cbor:"29,keyasint,omitempty" json:"max_pin_length,omitempty"`
	EncCredStoreState           []byte   `cbor:"30,keyasint,omitempty" json:"enc_cred_store_state,omitempty"`
	AuthenticatorConfigCommands []uint   `cbor:"31,keyasint,omitempty" json:"authenticator_config_commands,omitempty"`
}

// AAGUIDString formats AAGUID as a canonical UUID string.
func (i *AuthenticatorInfo) AAGUIDString() string {
	if len(i.AAGUID) != 16 {
		return hex.EncodeToString(i.AAGUID)
	}
	h := hex.EncodeToString(i.AAGUID)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// SupportsCTAP1 reports whether U2F_V2 is advertised.
func (i *AuthenticatorInfo) SupportsCTAP1() bool { return hasVersion(i.Versions, VersionU2FV2) }

// SupportsCTAP20 reports whether FIDO_2_0 is advertised.
func (i *AuthenticatorInfo) SupportsCTAP20() bool { return hasVersion(i.Versions, VersionFIDO20) }

// SupportsCTAP21Pre reports whether FIDO_2_1_PRE is advertised.
func (i *AuthenticatorInfo) SupportsCTAP21Pre() bool {
	return hasVersion(i.Versions, VersionFIDO21Pre)
}

// SupportsCTAP21 reports whether FIDO_2_1, FIDO_2_2, or FIDO_2_3 is advertised.
func (i *AuthenticatorInfo) SupportsCTAP21() bool {
	return hasVersion(i.Versions, VersionFIDO21) ||
		hasVersion(i.Versions, VersionFIDO22) ||
		hasVersion(i.Versions, VersionFIDO23)
}

// SupportsCTAP22 reports whether FIDO_2_2 or FIDO_2_3 is advertised.
// Per CTAP 2.3 §6.4, no FIDO_2_2 string was defined; CTAP 2.3 is strictly
// backwards-compatible with CTAP 2.2.
func (i *AuthenticatorInfo) SupportsCTAP22() bool {
	return hasVersion(i.Versions, VersionFIDO22) || hasVersion(i.Versions, VersionFIDO23)
}

// SupportsCTAP23 reports whether FIDO_2_3 is advertised.
func (i *AuthenticatorInfo) SupportsCTAP23() bool { return hasVersion(i.Versions, VersionFIDO23) }

// SupportsExtension reports whether the named CTAP extension is advertised.
func (i *AuthenticatorInfo) SupportsExtension(name string) bool {
	return slices.Contains(i.Extensions, name)
}

// SupportsPersistentAuthToken reports whether CTAP 2.2/2.3 persistent
// PIN/UV auth tokens (PPUAT / PCMR) are supported.
func (i *AuthenticatorInfo) SupportsPersistentAuthToken() bool {
	return i.Options["persistentUvAuthToken"]
}

// SupportsConfigCommand reports whether the given authenticatorConfig subcommand
// (e.g. [ConfigCmdEnableLongTouchForReset]) is advertised in key 0x1F
// (authenticatorConfigCommands), falling back to options.authnrCfg when key
// 0x1F is omitted by pre-2.3 authenticators.
func (i *AuthenticatorInfo) SupportsConfigCommand(subCmd uint) bool {
	if len(i.AuthenticatorConfigCommands) > 0 {
		return slices.Contains(i.AuthenticatorConfigCommands, subCmd)
	}
	return i.Options["authnrCfg"] && subCmd <= ConfigCmdSetMinPINLength
}

// PINComplexityPolicyURLString returns the UTF-8 URL string decoded from
// PINComplexityPolicyURL (key 0x1C), or "" if absent.
func (i *AuthenticatorInfo) PINComplexityPolicyURLString() string {
	return string(i.PINComplexityPolicyURL)
}

// DecryptIdentifier decrypts EncIdentifier (key 0x19) using the Persistent
// PIN/UV Auth Token (PPUAT) per CTAP 2.3 §6.4 (HKDF-SHA-256 + AES-128-CBC).
func (i *AuthenticatorInfo) DecryptIdentifier(ppuat []byte) ([]byte, error) {
	if len(i.EncIdentifier) == 0 {
		return nil, ErrUnsupported
	}
	return decryptPPUATField(ppuat, i.EncIdentifier, "encIdentifier")
}

// DecryptCredStoreState decrypts EncCredStoreState (key 0x1E) using the
// Persistent PIN/UV Auth Token (PPUAT) per CTAP 2.3 §6.4 (HKDF-SHA-256 + AES-128-CBC).
func (i *AuthenticatorInfo) DecryptCredStoreState(ppuat []byte) ([]byte, error) {
	if len(i.EncCredStoreState) == 0 {
		return nil, ErrUnsupported
	}
	return decryptPPUATField(ppuat, i.EncCredStoreState, "encCredStoreState")
}

// PreferredPinProtocol returns the highest supported PIN/UV auth protocol (2 or 1).
func (i *AuthenticatorInfo) PreferredPinProtocol() uint {
	if slices.Contains(i.PinUvAuthProtocols, 2) {
		return 2
	}
	return 1
}

// PubKeyCredParam identifies a COSE public-key credential algorithm (e.g. ES256 = -7, EdDSA = -8).
type PubKeyCredParam struct {
	Type string `cbor:"type" json:"type"`
	Alg  int    `cbor:"alg" json:"alg"`
}

// RelyingParty identifies a WebAuthn Relying Party.
type RelyingParty struct {
	ID       string `cbor:"id" json:"id"`
	Name     string `cbor:"name,omitempty" json:"name,omitempty"`
	RPIDHash []byte `cbor:"-" json:"rp_id_hash,omitempty"`
}

// UserEntity identifies a WebAuthn user account.
type UserEntity struct {
	ID          []byte `cbor:"id" json:"id"`
	Name        string `cbor:"name,omitempty" json:"name,omitempty"`
	DisplayName string `cbor:"displayName,omitempty" json:"display_name,omitempty"`
}

// CredentialDescriptor identifies a WebAuthn credential.
type CredentialDescriptor struct {
	Type       string   `cbor:"type" json:"type"`
	ID         []byte   `cbor:"id" json:"id"`
	Transports []string `cbor:"transports,omitempty" json:"transports,omitempty"`
}

// GetInfo calls CTAP2 authenticatorGetInfo (0x04) and caches the result on c.
func (c *Client) GetInfo(ctx context.Context) (*AuthenticatorInfo, error) {
	var info AuthenticatorInfo
	if err := c.callCBOR(ctx, CmdGetInfo, nil, &info); err != nil {
		return nil, err
	}
	c.cachedInfo = &info
	return &info, nil
}

// Selection calls CTAP 2.1 authenticatorSelection (0x0B), prompting the user
// to touch the authenticator to identify it.
func (c *Client) Selection(ctx context.Context) error {
	return c.callCBOR(ctx, CmdSelection, nil, nil)
}

// Reset calls CTAP2 authenticatorReset (0x07), factory-resetting the authenticator.
func (c *Client) Reset(ctx context.Context) error {
	c.cachedInfo = nil
	return c.callCBOR(ctx, CmdReset, nil, nil)
}

// MakeCredentialRequest configures [Client.MakeCredential] (CTAP2 0x01).
type MakeCredentialRequest struct {
	ClientDataHash               []byte
	RP                           RelyingParty
	User                         UserEntity
	PubKeyCredParams             []PubKeyCredParam
	ExcludeList                  []CredentialDescriptor
	Extensions                   map[string]any
	Options                      map[string]bool // e.g. {"rk": true, "uv": true}
	PinToken                     *PINToken
	EnterpriseAttestation        uint
	AttestationFormatsPreference []string         // CTAP 2.2/2.3 param 0x0B (e.g. ["packed", "none"])
	HMACSecret                   *HMACSecretInput // CTAP 2.2/2.3 hmac-secret-mc extension input
}

// CompoundAttestationStatement represents one sub-statement inside a WebAuthn
// Level 3 §8.9 "compound" attestation statement (e.g. classical + PQC).
type CompoundAttestationStatement struct {
	Format  string         `cbor:"fmt" json:"fmt"`
	AttStmt map[string]any `cbor:"attStmt" json:"att_stmt"`
}

// MakeCredentialResponse holds the attestation object returned by [Client.MakeCredential].
type MakeCredentialResponse struct {
	Format                   string                         `cbor:"1,keyasint" json:"fmt"`
	AuthData                 []byte                         `cbor:"2,keyasint" json:"auth_data"`
	AttStmt                  map[string]any                 `cbor:"-" json:"att_stmt,omitempty"`
	CompoundAttStmt          []CompoundAttestationStatement `cbor:"-" json:"compound_att_stmt,omitempty"`
	AttStmtRaw               cbor.RawMessage                `cbor:"3,keyasint,omitempty" json:"-"`
	EnterpriseAttestation    bool                           `cbor:"4,keyasint,omitempty" json:"ep_att,omitempty"`
	LargeBlobKey             []byte                         `cbor:"5,keyasint,omitempty" json:"large_blob_key,omitempty"`
	UnsignedExtensionOutputs map[string]any                 `cbor:"6,keyasint,omitempty" json:"unsigned_extension_outputs,omitempty"`
	HMACSecret               *HMACSecretOutput              `cbor:"-" json:"hmac_secret,omitempty"`
}

// MakeCredential creates a new WebAuthn / FIDO2 credential (CTAP2 0x01).
func (c *Client) MakeCredential(ctx context.Context, req MakeCredentialRequest) (*MakeCredentialResponse, error) {
	if len(req.ClientDataHash) != 32 {
		return nil, errors.New("ctap: ClientDataHash must be 32 bytes")
	}
	params := req.PubKeyCredParams
	if len(params) == 0 {
		params = []PubKeyCredParam{
			{Type: "public-key", Alg: COSEAlgES256},
			{Type: "public-key", Alg: COSEAlgEdDSA},
		}
	}

	var exts map[string]any
	if len(req.Extensions) > 0 {
		exts = maps.Clone(req.Extensions)
	}
	var hmacSess *pinSession
	if req.HMACSecret != nil {
		var hmacParam map[int]any
		var err error
		hmacSess, hmacParam, err = c.prepareHMACSecret(ctx, req.HMACSecret)
		if err != nil {
			return nil, err
		}
		defer hmacSess.clear()
		if exts == nil {
			exts = map[string]any{}
		}
		exts["hmac-secret-mc"] = hmacParam
	}

	m := map[int]any{
		1: req.ClientDataHash,
		2: req.RP,
		3: req.User,
		4: params,
	}
	if len(req.ExcludeList) > 0 {
		m[5] = req.ExcludeList
	}
	if len(exts) > 0 {
		m[6] = exts
	}
	if len(req.Options) > 0 {
		m[7] = req.Options
	}
	if req.PinToken != nil {
		m[8] = req.PinToken.Authenticate(req.ClientDataHash)
		m[9] = req.PinToken.Protocol
	}
	if req.EnterpriseAttestation > 0 {
		m[10] = req.EnterpriseAttestation
	}
	if len(req.AttestationFormatsPreference) > 0 {
		m[11] = req.AttestationFormatsPreference
	}
	var out MakeCredentialResponse
	if err := c.callCBOR(ctx, CmdMakeCredential, m, &out); err != nil {
		return nil, err
	}
	if len(out.AttStmtRaw) > 0 {
		// WebAuthn Level 3 §8.9 "compound" encodes attStmt as a CBOR array
		// of {fmt, attStmt} sub-statements; all other formats use a CBOR map.
		if out.Format == "compound" || (out.AttStmtRaw[0]&0xE0) == 0x80 {
			if err := cbor.Unmarshal(out.AttStmtRaw, &out.CompoundAttStmt); err != nil {
				return nil, fmt.Errorf("ctap: decode compound attStmt: %w", err)
			}
		} else {
			if err := cbor.Unmarshal(out.AttStmtRaw, &out.AttStmt); err != nil {
				return nil, fmt.Errorf("ctap: decode attStmt: %w", err)
			}
		}
	}
	if hmacSess != nil {
		hs, err := extractHMACSecret(out.AuthData, hmacSess, "hmac-secret-mc", "hmac-secret")
		if err != nil {
			return nil, err
		}
		out.HMACSecret = hs
	}
	return &out, nil
}

// GetAssertionRequest configures [Client.GetAssertion] (CTAP2 0x02).
type GetAssertionRequest struct {
	RPID           string
	ClientDataHash []byte
	AllowList      []CredentialDescriptor
	Extensions     map[string]any
	Options        map[string]bool // e.g. {"up": true, "uv": true}
	PinToken       *PINToken
	HMACSecret     *HMACSecretInput // hmac-secret PRF extension input
}

// Assertion holds one assertion returned by [Client.GetAssertion] / GetNextAssertion.
type Assertion struct {
	Credential               *CredentialDescriptor `cbor:"1,keyasint,omitempty" json:"credential,omitempty"`
	AuthData                 []byte                `cbor:"2,keyasint" json:"auth_data"`
	Signature                []byte                `cbor:"3,keyasint" json:"signature"`
	User                     *UserEntity           `cbor:"4,keyasint,omitempty" json:"user,omitempty"`
	NumberOfCredentials      uint                  `cbor:"5,keyasint,omitempty" json:"number_of_credentials,omitempty"`
	UserSelected             bool                  `cbor:"6,keyasint,omitempty" json:"user_selected,omitempty"`
	LargeBlobKey             []byte                `cbor:"7,keyasint,omitempty" json:"large_blob_key,omitempty"`
	UnsignedExtensionOutputs map[string]any        `cbor:"8,keyasint,omitempty" json:"unsigned_extension_outputs,omitempty"`
	HMACSecret               *HMACSecretOutput     `cbor:"-" json:"hmac_secret,omitempty"`
}

// GetAssertion performs CTAP2 authenticatorGetAssertion (0x02) and automatically
// retrieves any additional matching assertions via authenticatorGetNextAssertion (0x08).
func (c *Client) GetAssertion(ctx context.Context, req GetAssertionRequest) ([]Assertion, error) {
	if len(req.ClientDataHash) != 32 {
		return nil, errors.New("ctap: ClientDataHash must be 32 bytes")
	}
	var exts map[string]any
	if len(req.Extensions) > 0 {
		exts = maps.Clone(req.Extensions)
	}
	var hmacSess *pinSession
	if req.HMACSecret != nil {
		var hmacParam map[int]any
		var err error
		hmacSess, hmacParam, err = c.prepareHMACSecret(ctx, req.HMACSecret)
		if err != nil {
			return nil, err
		}
		defer hmacSess.clear()
		if exts == nil {
			exts = map[string]any{}
		}
		exts["hmac-secret"] = hmacParam
	}

	m := map[int]any{
		1: req.RPID,
		2: req.ClientDataHash,
	}
	if len(req.AllowList) > 0 {
		m[3] = req.AllowList
	}
	if len(exts) > 0 {
		m[4] = exts
	}
	if len(req.Options) > 0 {
		m[5] = req.Options
	}
	if req.PinToken != nil {
		m[6] = req.PinToken.Authenticate(req.ClientDataHash)
		m[7] = req.PinToken.Protocol
	}
	var first Assertion
	if err := c.callCBOR(ctx, CmdGetAssertion, m, &first); err != nil {
		return nil, err
	}
	out := []Assertion{first}
	for i := uint(1); i < first.NumberOfCredentials; i++ {
		var next Assertion
		if err := c.callCBOR(ctx, CmdGetNextAssertion, nil, &next); err != nil {
			return out, err
		}
		out = append(out, next)
	}
	if hmacSess != nil {
		for i := range out {
			hs, err := extractHMACSecret(out[i].AuthData, hmacSess, "hmac-secret")
			if err != nil {
				return out, err
			}
			out[i].HMACSecret = hs
		}
	}
	return out, nil
}
