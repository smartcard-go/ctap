package ctap

import "context"

// EnableEnterpriseAttestation enables enterprise attestation (CTAP 2.1
// authenticatorConfig subcommand 0x01).
func (c *Client) EnableEnterpriseAttestation(ctx context.Context, token *PINToken) error {
	authMsg := configAuthMessage(0x01, nil)
	if err := c.callCBOR(ctx, CmdAuthenticatorConfig, map[int]any{
		1: uint(0x01), // enableEnterpriseAttestation
		3: token.Protocol,
		4: token.Authenticate(authMsg),
	}, nil); err != nil {
		return err
	}
	c.cachedInfo = nil
	return nil
}

// SetMinPINLength configures the minimum PIN length, allowed RP IDs, and
// optional forceChangePin (CTAP 2.1 authenticatorConfig subcommand 0x02).
func (c *Client) SetMinPINLength(ctx context.Context, token *PINToken, minLen uint, rpIDs []string, forceChange bool) error {
	sub := map[int]any{}
	if minLen > 0 {
		sub[1] = minLen
	}
	if len(rpIDs) > 0 {
		sub[2] = rpIDs
	}
	if forceChange {
		sub[3] = true
	}
	subBytes, err := ctapEncMode.Marshal(sub)
	if err != nil {
		return err
	}
	if err := c.callCBOR(ctx, CmdAuthenticatorConfig, map[int]any{
		1: uint(0x02), // setMinPINLength
		2: sub,
		3: token.Protocol,
		4: token.Authenticate(configAuthMessage(0x02, subBytes)),
	}, nil); err != nil {
		return err
	}
	c.cachedInfo = nil
	return nil
}

// SetPINComplexityPolicy configures minimum PIN length and CTAP 2.2
// pinComplexityPolicy enforcement via authenticatorConfig subcommand 0x02.
func (c *Client) SetPINComplexityPolicy(ctx context.Context, token *PINToken, minLen uint, enforceComplexity bool, forceChange bool) error {
	sub := map[int]any{}
	if minLen > 0 {
		sub[1] = minLen
	}
	if forceChange {
		sub[3] = true
	}
	sub[4] = enforceComplexity // CTAP 2.2 minPINLengthRPIDs/pinComplexityPolicy param
	subBytes, err := ctapEncMode.Marshal(sub)
	if err != nil {
		return err
	}
	if err := c.callCBOR(ctx, CmdAuthenticatorConfig, map[int]any{
		1: uint(0x02),
		2: sub,
		3: token.Protocol,
		4: token.Authenticate(configAuthMessage(0x02, subBytes)),
	}, nil); err != nil {
		return err
	}
	c.cachedInfo = nil
	return nil
}

// ToggleAlwaysUV toggles the CTAP 2.1 alwaysUv option (authenticatorConfig subcommand 0x03).
func (c *Client) ToggleAlwaysUV(ctx context.Context, token *PINToken) error {
	authMsg := configAuthMessage(0x03, nil)
	if err := c.callCBOR(ctx, CmdAuthenticatorConfig, map[int]any{
		1: uint(0x03), // toggleAlwaysUv
		3: token.Protocol,
		4: token.Authenticate(authMsg),
	}, nil); err != nil {
		return err
	}
	c.cachedInfo = nil
	return nil
}

func configAuthMessage(subCmd byte, subParamsCBOR []byte) []byte {
	msg := make([]byte, 32+2+len(subParamsCBOR))
	for i := range 32 {
		msg[i] = 0xFF
	}
	msg[32] = CmdAuthenticatorConfig
	msg[33] = subCmd
	copy(msg[34:], subParamsCBOR)
	return msg
}
