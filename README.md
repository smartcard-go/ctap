# smartcard-go/ctap

Pure-Go (`CGO_ENABLED=0`) implementation of **all FIDO CTAP protocol versions**
(**CTAP 1.0 / FIDO U2F**, **CTAP 2.0**, **CTAP 2.1-PRE**, **CTAP 2.1**, **CTAP 2.2**,
and **CTAP 2.3**) over both **USB CTAPHID** ([`smartcard-go/hid`](https://github.com/smartcard-go/hid))
and **ISO/IEC 7816-4 NFC/CCID** ([`smartcard-go/iso7816`](https://github.com/smartcard-go/iso7816) +
[`smartcard-go/pcsc`](https://github.com/smartcard-go/pcsc)).

## Supported Protocol Versions & Features

- **CTAP 1.0 (FIDO U2F)**: `U2FVersion`, `U2FRegister`, `U2FAuthenticate`
- **CTAP 2.0**: `GetInfo`, `MakeCredential`, `GetAssertion` (+ `GetNextAssertion`), `ClientPIN` (PIN/UV Auth Protocol 1), `Reset`, `hmac-secret`
- **CTAP 2.1-PRE & CTAP 2.1**: PIN/UV Auth Protocol 2 (HKDF-SHA-256), `GetPINToken` / `GetUVToken` with permissions, Credential Management (`0x0A` & automatic `0x41` preview fallback), Biometric Enrollment (`0x09` & automatic `0x40` preview fallback), Large Blobs (`0x0C`), Authenticator Config (`0x0D`), and `Selection` (`0x0B`)
- **CTAP 2.2 & CTAP 2.3**: `FIDO_2_3` version detection, full `GetInfo` keys `1..31` (`attestationFormats`, `uvCountSinceLastPinEntry`, `longTouchForReset`, `encIdentifier`, `transportsForReset`, `pinComplexityPolicy`, `pinComplexityPolicyURL`, `maxPINLength`, `encCredStoreState`, `authenticatorConfigCommands`), Persistent PIN/UV Auth Token (**PPUAT** / `pcmr` `0x40`) with HKDF-SHA-256 + AES-128-CBC decryption for `encIdentifier` & `encCredStoreState`, `attestationFormatsPreference` (`0x0B`), **`hmac-secret-mc`** & **`hmac-secret`** PRF derivation, `thirdPartyPayment`, `SetPINComplexityPolicy`, and `EnableLongTouchForReset` (`0x04`)
- **Transports**: Full CTAPHID framing (`INIT`, `PING`, `MSG`, `CBOR`, `WINK`, `CANCEL`, `KEEPALIVE`), ISO 7816-4 NFC/CCID (`smart-card`), unified `Discover` + `OpenDescriptor`, and an in-memory **`ctaptest`** virtual authenticator for both USB HID and NFC testing.
