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

// MinPINLengthConfig configures authenticatorConfig setMinPINLength (0x03).
type MinPINLengthConfig struct {
	MinPINLength      uint
	RPIDs             []string
	ForceChange       bool
	EnforceComplexity *bool // CTAP 2.2/2.3 pinComplexityPolicy (param 0x04)
}

// ConfigureMinPINLength applies minimum PIN length, allowed RP IDs,
// forceChangePin, and/or CTAP 2.3 PIN complexity policy in a single
// authenticatorConfig (0x03) call.
func (c *Client) ConfigureMinPINLength(ctx context.Context, token *PINToken, cfg MinPINLengthConfig) error {
	sub := map[int]any{}
	if cfg.MinPINLength > 0 {
		sub[1] = cfg.MinPINLength
	}
	if len(cfg.RPIDs) > 0 {
		sub[2] = cfg.RPIDs
	}
	if cfg.ForceChange {
		sub[3] = true
	}
	if cfg.EnforceComplexity != nil {
		sub[4] = *cfg.EnforceComplexity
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

// SetMinPINLength configures the minimum PIN length, allowed RP IDs, and
// optional forceChangePin (CTAP 2.1 authenticatorConfig subcommand 0x03).
func (c *Client) SetMinPINLength(ctx context.Context, token *PINToken, minLen uint, rpIDs []string, forceChange bool) error {
	return c.ConfigureMinPINLength(ctx, token, MinPINLengthConfig{
		MinPINLength: minLen,
		RPIDs:        rpIDs,
		ForceChange:  forceChange,
	})
}

// SetPINComplexityPolicy configures minimum PIN length and CTAP 2.2/2.3
// pinComplexityPolicy enforcement via authenticatorConfig subcommand 0x03.
func (c *Client) SetPINComplexityPolicy(ctx context.Context, token *PINToken, minLen uint, enforceComplexity bool, forceChange bool) error {
	return c.ConfigureMinPINLength(ctx, token, MinPINLengthConfig{
		MinPINLength:      minLen,
		ForceChange:       forceChange,
		EnforceComplexity: &enforceComplexity,
	})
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
