package ctap

import "context"

// CTAP 2.1 / 2.3 authenticatorConfig (0x0D) subcommand identifiers (§6.11).
const (
	ConfigCmdEnableEnterpriseAttestation uint = 0x01
	ConfigCmdToggleAlwaysUV              uint = 0x02
	ConfigCmdSetMinPINLength             uint = 0x03
	ConfigCmdEnableLongTouchForReset     uint = 0x04 // CTAP 2.3 §6.11.5
	ConfigCmdVendorPrototype             uint = 0xFF
)

// EnableEnterpriseAttestation enables enterprise attestation (CTAP 2.1
// authenticatorConfig subcommand 0x01).
func (c *Client) EnableEnterpriseAttestation(ctx context.Context, token *PINToken) error {
	authMsg := configAuthMessage(byte(ConfigCmdEnableEnterpriseAttestation), nil)
	if err := c.callCBOR(ctx, CmdAuthenticatorConfig, map[int]any{
		1: ConfigCmdEnableEnterpriseAttestation,
		3: token.Protocol,
		4: token.Authenticate(authMsg),
	}, nil); err != nil {
		return err
	}
	c.cachedInfo = nil
	return nil
}

// ToggleAlwaysUV toggles the CTAP 2.1 alwaysUv option (authenticatorConfig
// subcommand 0x02).
func (c *Client) ToggleAlwaysUV(ctx context.Context, token *PINToken) error {
	authMsg := configAuthMessage(byte(ConfigCmdToggleAlwaysUV), nil)
	if err := c.callCBOR(ctx, CmdAuthenticatorConfig, map[int]any{
		1: ConfigCmdToggleAlwaysUV,
		3: token.Protocol,
		4: token.Authenticate(authMsg),
	}, nil); err != nil {
		return err
	}
	c.cachedInfo = nil
	return nil
}

// SetMinPINLength configures the minimum PIN length, allowed RP IDs, and
// optional forceChangePin (CTAP 2.1 authenticatorConfig subcommand 0x03).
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
		1: ConfigCmdSetMinPINLength,
		2: sub,
		3: token.Protocol,
		4: token.Authenticate(configAuthMessage(byte(ConfigCmdSetMinPINLength), subBytes)),
	}, nil); err != nil {
		return err
	}
	c.cachedInfo = nil
	return nil
}

// SetPINComplexityPolicy configures minimum PIN length and CTAP 2.2/2.3
// pinComplexityPolicy enforcement via authenticatorConfig subcommand 0x03.
func (c *Client) SetPINComplexityPolicy(ctx context.Context, token *PINToken, minLen uint, enforceComplexity bool, forceChange bool) error {
	sub := map[int]any{}
	if minLen > 0 {
		sub[1] = minLen
	}
	if forceChange {
		sub[3] = true
	}
	sub[4] = enforceComplexity // CTAP 2.2/2.3 pinComplexityPolicy param (0x04)
	subBytes, err := ctapEncMode.Marshal(sub)
	if err != nil {
		return err
	}
	if err := c.callCBOR(ctx, CmdAuthenticatorConfig, map[int]any{
		1: ConfigCmdSetMinPINLength,
		2: sub,
		3: token.Protocol,
		4: token.Authenticate(configAuthMessage(byte(ConfigCmdSetMinPINLength), subBytes)),
	}, nil); err != nil {
		return err
	}
	c.cachedInfo = nil
	return nil
}

// EnableLongTouchForReset enables CTAP 2.3 long-touch confirmation for
// authenticatorReset (authenticatorConfig subcommand 0x04, §6.11.5).
func (c *Client) EnableLongTouchForReset(ctx context.Context, token *PINToken) error {
	authMsg := configAuthMessage(byte(ConfigCmdEnableLongTouchForReset), nil)
	if err := c.callCBOR(ctx, CmdAuthenticatorConfig, map[int]any{
		1: ConfigCmdEnableLongTouchForReset,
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
