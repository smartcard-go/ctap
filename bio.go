package ctap

import (
	"context"
	"errors"
)

// BioModalityFingerprint is the CTAP 2.1 biometric modality value for fingerprints.
const BioModalityFingerprint uint = 0x01

// FingerprintSensorInfo describes the authenticator's biometric sensor.
type FingerprintSensorInfo struct {
	Modality                        uint `cbor:"1,keyasint" json:"modality"`
	FingerprintKind                 uint `cbor:"2,keyasint" json:"fingerprint_kind"` // 1=touch, 2=swipe
	MaxCaptureSamplesRequired       uint `cbor:"3,keyasint" json:"max_capture_samples_required"`
	MaxTemplateFriendlyNameBytes    uint `cbor:"7,keyasint,omitempty" json:"max_template_friendly_name_bytes,omitempty"`
}

// BioTemplate identifies a stored biometric enrollment template.
type BioTemplate struct {
	ID           []byte `cbor:"1,keyasint" json:"id"`
	FriendlyName string `cbor:"2,keyasint,omitempty" json:"friendly_name,omitempty"`
}

// EnrollSampleResult is returned by [Client.EnrollBegin] and [Client.EnrollCaptureNextSample].
type EnrollSampleResult struct {
	TemplateID       []byte `cbor:"4,keyasint,omitempty" json:"template_id,omitempty"`
	LastEnrollSample uint   `cbor:"5,keyasint" json:"last_enroll_sample_status"`
	RemainingSamples uint   `cbor:"6,keyasint" json:"remaining_samples"`
}

func (c *Client) bioCmd(ctx context.Context) (byte, error) {
	info, err := c.info(ctx)
	if err != nil {
		return CmdBioEnrollment, nil
	}
	if _, ok := info.Options["bioEnroll"]; ok {
		return CmdBioEnrollment, nil
	}
	if _, ok := info.Options["userVerificationMgmtPreview"]; ok {
		return CmdBioEnrollmentPre, nil
	}
	return 0, ErrUnsupported
}

// GetFingerprintSensorInfo queries biometric sensor capabilities (subcommand 0x07).
func (c *Client) GetFingerprintSensorInfo(ctx context.Context) (*FingerprintSensorInfo, error) {
	cmd, err := c.bioCmd(ctx)
	if err != nil {
		return nil, err
	}
	var out FingerprintSensorInfo
	if err := c.callCBOR(ctx, cmd, map[int]any{
		1: BioModalityFingerprint,
		2: uint(0x07), // getFingerprintSensorInfo
	}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EnumerateEnrollments lists all enrolled fingerprint templates (subcommand 0x04).
func (c *Client) EnumerateEnrollments(ctx context.Context, token *PINToken) ([]BioTemplate, error) {
	cmd, err := c.bioCmd(ctx)
	if err != nil {
		return nil, err
	}
	authMsg := []byte{byte(BioModalityFingerprint), 0x04}
	var resp struct {
		Templates []BioTemplate `cbor:"7,keyasint"`
	}
	err = c.callCBOR(ctx, cmd, map[int]any{
		1: BioModalityFingerprint,
		2: uint(0x04), // enumerateEnrollments
		4: token.Protocol,
		5: token.Authenticate(authMsg),
	}, &resp)
	if err != nil {
		var se StatusError
		if errors.As(err, &se) && (byte(se) == StatusInvalidOption || byte(se) == StatusNoCredentials) {
			return nil, nil
		}
		return nil, err
	}
	return resp.Templates, nil
}

// EnrollBegin starts a new fingerprint enrollment (subcommand 0x01).
func (c *Client) EnrollBegin(ctx context.Context, token *PINToken, timeoutMS uint) (*EnrollSampleResult, error) {
	cmd, err := c.bioCmd(ctx)
	if err != nil {
		return nil, err
	}
	var sub map[int]any
	authMsg := []byte{byte(BioModalityFingerprint), 0x01}
	if timeoutMS > 0 {
		sub = map[int]any{3: timeoutMS}
		subBytes, err := ctapEncMode.Marshal(sub)
		if err != nil {
			return nil, err
		}
		authMsg = append(authMsg, subBytes...)
	}
	req := map[int]any{
		1: BioModalityFingerprint,
		2: uint(0x01), // enrollBegin
		4: token.Protocol,
		5: token.Authenticate(authMsg),
	}
	if sub != nil {
		req[3] = sub
	}
	var out EnrollSampleResult
	if err := c.callCBOR(ctx, cmd, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EnrollCaptureNextSample captures an additional fingerprint sample for templateID (subcommand 0x02).
func (c *Client) EnrollCaptureNextSample(ctx context.Context, token *PINToken, templateID []byte, timeoutMS uint) (*EnrollSampleResult, error) {
	cmd, err := c.bioCmd(ctx)
	if err != nil {
		return nil, err
	}
	sub := map[int]any{1: templateID}
	if timeoutMS > 0 {
		sub[3] = timeoutMS
	}
	subBytes, err := ctapEncMode.Marshal(sub)
	if err != nil {
		return nil, err
	}
	authMsg := append([]byte{byte(BioModalityFingerprint), 0x02}, subBytes...)
	var out EnrollSampleResult
	if err := c.callCBOR(ctx, cmd, map[int]any{
		1: BioModalityFingerprint,
		2: uint(0x02), // enrollCaptureNextSample
		3: sub,
		4: token.Protocol,
		5: token.Authenticate(authMsg),
	}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CancelEnrollment cancels an in-progress fingerprint enrollment (subcommand 0x03).
func (c *Client) CancelEnrollment(ctx context.Context) error {
	cmd, err := c.bioCmd(ctx)
	if err != nil {
		return err
	}
	return c.callCBOR(ctx, cmd, map[int]any{
		1: BioModalityFingerprint,
		2: uint(0x03), // cancelCurrentEnrollment
	}, nil)
}

// SetBioFriendlyName assigns a human-readable name to an enrolled fingerprint (subcommand 0x05).
func (c *Client) SetBioFriendlyName(ctx context.Context, token *PINToken, templateID []byte, name string) error {
	cmd, err := c.bioCmd(ctx)
	if err != nil {
		return err
	}
	sub := map[int]any{1: templateID, 2: name}
	subBytes, err := ctapEncMode.Marshal(sub)
	if err != nil {
		return err
	}
	authMsg := append([]byte{byte(BioModalityFingerprint), 0x05}, subBytes...)
	return c.callCBOR(ctx, cmd, map[int]any{
		1: BioModalityFingerprint,
		2: uint(0x05), // setFriendlyName
		3: sub,
		4: token.Protocol,
		5: token.Authenticate(authMsg),
	}, nil)
}

// RemoveEnrollment deletes an enrolled fingerprint template (subcommand 0x06).
func (c *Client) RemoveEnrollment(ctx context.Context, token *PINToken, templateID []byte) error {
	cmd, err := c.bioCmd(ctx)
	if err != nil {
		return err
	}
	sub := map[int]any{1: templateID}
	subBytes, err := ctapEncMode.Marshal(sub)
	if err != nil {
		return err
	}
	authMsg := append([]byte{byte(BioModalityFingerprint), 0x06}, subBytes...)
	return c.callCBOR(ctx, cmd, map[int]any{
		1: BioModalityFingerprint,
		2: uint(0x06), // removeEnrollment
		3: sub,
		4: token.Protocol,
		5: token.Authenticate(authMsg),
	}, nil)
}
