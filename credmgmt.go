package ctap

import (
	"context"
	"errors"

	"github.com/fxamacker/cbor/v2"
)

// CredentialMetadata holds CTAP 2.1 credential storage counts.
type CredentialMetadata struct {
	ExistingResidentCredentials uint `cbor:"1,keyasint" json:"existing"`
	MaxPossibleRemainingCreds   uint `cbor:"2,keyasint" json:"remaining"`
}

// DiscoverableCredential describes one stored discoverable credential (passkey).
type DiscoverableCredential struct {
	RP                RelyingParty         `json:"rp"`
	User              UserEntity           `json:"user"`
	CredentialID      CredentialDescriptor `json:"credential_id"`
	PublicKey         *COSEKey             `json:"public_key,omitempty"`
	CredProtect       uint                 `json:"cred_protect,omitempty"`
	LargeBlobKey      []byte               `json:"large_blob_key,omitempty"`
	ThirdPartyPayment bool                 `json:"third_party_payment,omitempty"`
}

func (c *Client) credMgmtCmd(ctx context.Context) (byte, error) {
	info, err := c.info(ctx)
	if err != nil {
		return CmdCredentialManagement, nil
	}
	if info.Options["credMgmt"] {
		return CmdCredentialManagement, nil
	}
	if info.Options["credentialMgmtPreview"] {
		return CmdCredentialManagementPre, nil
	}
	return 0, ErrUnsupported
}

// CredentialMetadata calls authenticatorCredentialManagement getCredsMetadata (0x01)
// using CTAP 2.1 (0x0A) or CTAP 2.1-PRE (0x41) automatically.
func (c *Client) CredentialMetadata(ctx context.Context, token *PINToken) (*CredentialMetadata, error) {
	cmd, err := c.credMgmtCmd(ctx)
	if err != nil {
		return nil, err
	}
	var out CredentialMetadata
	if err := c.callCBOR(ctx, cmd, map[int]any{
		1: uint(0x01),
		3: token.Protocol,
		4: token.Authenticate([]byte{0x01}),
	}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListCredentials enumerates all discoverable credentials across all Relying
// Parties (supporting both CTAP 2.1 and CTAP 2.1-PRE).
func (c *Client) ListCredentials(ctx context.Context, token *PINToken) ([]DiscoverableCredential, error) {
	cmd, err := c.credMgmtCmd(ctx)
	if err != nil {
		return nil, err
	}

	type rpResp struct {
		RP       RelyingParty `cbor:"3,keyasint"`
		RPIDHash []byte       `cbor:"4,keyasint"`
		TotalRPs uint         `cbor:"5,keyasint"`
	}
	var firstRP rpResp
	err = c.callCBOR(ctx, cmd, map[int]any{
		1: uint(0x02), // enumerateRPsBegin
		3: token.Protocol,
		4: token.Authenticate([]byte{0x02}),
	}, &firstRP)
	if err != nil {
		var se StatusError
		if errors.As(err, &se) && byte(se) == StatusNoCredentials {
			return nil, nil
		}
		return nil, err
	}

	firstRP.RP.RPIDHash = firstRP.RPIDHash
	rps := []RelyingParty{firstRP.RP}
	for i := uint(1); i < firstRP.TotalRPs; i++ {
		var nextRP rpResp
		if err := c.callCBOR(ctx, cmd, map[int]any{1: uint(0x03)}, &nextRP); err != nil {
			return nil, err
		}
		nextRP.RP.RPIDHash = nextRP.RPIDHash
		rps = append(rps, nextRP.RP)
	}

	type credResp struct {
		User              UserEntity           `cbor:"6,keyasint"`
		CredentialID      CredentialDescriptor `cbor:"7,keyasint"`
		PublicKey         cbor.RawMessage      `cbor:"8,keyasint,omitempty"`
		TotalCreds        uint                 `cbor:"9,keyasint"`
		CredProtect       uint                 `cbor:"10,keyasint,omitempty"`
		LargeBlobKey      []byte               `cbor:"11,keyasint,omitempty"`
		ThirdPartyPayment bool                 `cbor:"12,keyasint,omitempty"`
	}
	toCred := func(rp RelyingParty, r credResp) DiscoverableCredential {
		var pk *COSEKey
		if len(r.PublicKey) > 0 {
			pk, _ = ParseCOSEKey(r.PublicKey)
		}
		return DiscoverableCredential{
			RP:                rp,
			User:              r.User,
			CredentialID:      r.CredentialID,
			PublicKey:         pk,
			CredProtect:       r.CredProtect,
			LargeBlobKey:      r.LargeBlobKey,
			ThirdPartyPayment: r.ThirdPartyPayment,
		}
	}
	var all []DiscoverableCredential
	for _, rp := range rps {
		subParams := map[int]any{1: rp.RPIDHash}
		subBytes, err := ctapEncMode.Marshal(subParams)
		if err != nil {
			return nil, err
		}
		var firstCred credResp
		if err := c.callCBOR(ctx, cmd, map[int]any{
			1: uint(0x04), // enumerateCredentialsBegin
			2: subParams,
			3: token.Protocol,
			4: token.Authenticate(append([]byte{0x04}, subBytes...)),
		}, &firstCred); err != nil {
			return nil, err
		}
		all = append(all, toCred(rp, firstCred))
		for i := uint(1); i < firstCred.TotalCreds; i++ {
			var nextCred credResp
			if err := c.callCBOR(ctx, cmd, map[int]any{1: uint(0x05)}, &nextCred); err != nil {
				return nil, err
			}
			all = append(all, toCred(rp, nextCred))
		}
	}
	return all, nil
}

// DeleteCredential removes the discoverable credential identified by credID.
func (c *Client) DeleteCredential(ctx context.Context, token *PINToken, credID []byte) error {
	cmd, err := c.credMgmtCmd(ctx)
	if err != nil {
		return err
	}
	subParams := map[int]any{
		2: CredentialDescriptor{Type: "public-key", ID: credID},
	}
	subBytes, err := ctapEncMode.Marshal(subParams)
	if err != nil {
		return err
	}
	return c.callCBOR(ctx, cmd, map[int]any{
		1: uint(0x06), // deleteCredential
		2: subParams,
		3: token.Protocol,
		4: token.Authenticate(append([]byte{0x06}, subBytes...)),
	}, nil)
}

// UpdateUserInformation updates the user metadata of a discoverable credential
// (CTAP 2.1 subcommand 0x07).
func (c *Client) UpdateUserInformation(ctx context.Context, token *PINToken, credID []byte, user UserEntity) error {
	cmd, err := c.credMgmtCmd(ctx)
	if err != nil {
		return err
	}
	subParams := map[int]any{
		2: CredentialDescriptor{Type: "public-key", ID: credID},
		3: user,
	}
	subBytes, err := ctapEncMode.Marshal(subParams)
	if err != nil {
		return err
	}
	return c.callCBOR(ctx, cmd, map[int]any{
		1: uint(0x07), // updateUserInformation
		2: subParams,
		3: token.Protocol,
		4: token.Authenticate(append([]byte{0x07}, subBytes...)),
	}, nil)
}
