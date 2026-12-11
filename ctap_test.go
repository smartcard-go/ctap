package ctap_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/hid/hidtest"
	"github.com/smartcard-go/pcsc/pcsctest"
)

func TestAllCTAPVersionsOverHIDAndNFC(t *testing.T) {
	ctx := context.Background()

	// 1. Register virtual CTAP 1/2.0/2.1/2.2 authenticator on BOTH USB HID and PC/SC NFC!
	authHID := ctaptest.New()
	hidSvc := hidtest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw0",
		VendorID:  0x1050,
		ProductID: 0x0407,
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "Virtual FIDO2 Key (USB)",
	}, authHID.HIDHandler())

	authNFC := ctaptest.New()
	pcscSvc := pcsctest.Use(t)
	pcscSvc.AddReader("Virtual NFC Reader", &pcsctest.Card{Respond: authNFC.ISO7816Responder()})

	devs, err := ctap.Discover(ctx, ctap.DiscoverOptions{Transport: ctap.TransportAuto})
	if err != nil || len(devs) != 2 {
		t.Fatalf("Discover = (%+v, %v), want 2 (1 HID + 1 NFC)", devs, err)
	}

	for _, desc := range devs {
		t.Run(string(desc.Transport), func(t *testing.T) {
			keepAlives := 0
			client, err := ctap.OpenDescriptor(ctx, desc, ctap.WithKeepAlive(func(ctap.KeepAliveStatus) {
				keepAlives++
			}))
			if err != nil {
				t.Fatalf("OpenDescriptor: %v", err)
			}
			defer func() { _ = client.Close() }()

			// CTAP 1.0 / U2F
			u2fVer, err := client.U2FVersion(ctx)
			if err != nil || u2fVer != "U2F_V2" {
				t.Fatalf("U2FVersion = (%q, %v), want U2F_V2", u2fVer, err)
			}
			chal := sha256.Sum256([]byte("u2f-challenge"))
			app := sha256.Sum256([]byte("https://example.com"))
			reg, err := client.U2FRegister(ctx, chal, app)
			if err != nil || len(reg.KeyHandle) == 0 || reg.AttestationCert == nil {
				t.Fatalf("U2FRegister = (%+v, %v)", reg, err)
			}
			authResp, err := client.U2FAuthenticate(ctx, ctap.U2FControlEnforceUP, chal, app, reg.KeyHandle)
			if err != nil || authResp.Counter < 2 || len(authResp.Signature) == 0 {
				t.Fatalf("U2FAuthenticate = (%+v, %v)", authResp, err)
			}

			// CTAP 2.0 / 2.1 / 2.3 GetInfo
			info, err := client.GetInfo(ctx)
			if err != nil {
				t.Fatalf("GetInfo: %v", err)
			}
			if !info.SupportsCTAP1() || !info.SupportsCTAP20() || !info.SupportsCTAP21() || !info.SupportsCTAP23() {
				t.Fatalf("expected all CTAP versions supported, got %v", info.Versions)
			}
			if desc.Transport == ctap.TransportHID && keepAlives == 0 {
				t.Fatalf("expected CTAPHID_KEEPALIVE callback to fire on USB HID")
			}

			// Wink / Selection
			if err := client.Wink(ctx); err != nil {
				t.Fatalf("Wink: %v", err)
			}

			// CTAP 2.0 MakeCredential + GetAssertion
			cdh := sha256.Sum256([]byte(`{"type":"webauthn.create"}`))
			mc, err := client.MakeCredential(ctx, ctap.MakeCredentialRequest{
				ClientDataHash: cdh[:],
				RP:             ctap.RelyingParty{ID: "example.com", Name: "Example"},
				User:           ctap.UserEntity{ID: []byte("uid-1"), Name: "bob", DisplayName: "Bob"},
				Options:        map[string]bool{"rk": true},
			})
			if err != nil || len(mc.AuthData) == 0 {
				t.Fatalf("MakeCredential = (%+v, %v)", mc, err)
			}
			asserts, err := client.GetAssertion(ctx, ctap.GetAssertionRequest{
				RPID:           "example.com",
				ClientDataHash: cdh[:],
			})
			if err != nil || len(asserts) != 1 || len(asserts[0].Signature) == 0 {
				t.Fatalf("GetAssertion = (%+v, %v)", asserts, err)
			}

			// CTAP 2.0 / 2.1 ClientPIN (Protocol 2)
			if err := client.SetPIN(ctx, []byte("123456")); err != nil {
				t.Fatalf("SetPIN: %v", err)
			}
			if err := client.ChangePIN(ctx, []byte("123456"), []byte("654321")); err != nil {
				t.Fatalf("ChangePIN: %v", err)
			}
			if retries, _, err := client.GetPINRetries(ctx); err != nil || retries != 8 {
				t.Fatalf("GetPINRetries = (%d, %v)", retries, err)
			}

			tok, err := client.GetPINToken(ctx, []byte("654321"),
				ctap.PermCredentialManagement|ctap.PermBioEnrollment|ctap.PermLargeBlobWrite|ctap.PermAuthenticatorConfig, "")
			if err != nil {
				t.Fatalf("GetPINToken: %v", err)
			}
			defer tok.Clear()

			// CTAP 2.1 Credential Management
			creds, err := client.ListCredentials(ctx, tok)
			if err != nil || len(creds) != 2 {
				t.Fatalf("ListCredentials = (%d, %v), want 2", len(creds), err)
			}
			if err := client.UpdateUserInformation(ctx, tok, creds[0].CredentialID.ID, ctap.UserEntity{
				ID: creds[0].User.ID, Name: "alice-updated", DisplayName: "Alice Updated",
			}); err != nil {
				t.Fatalf("UpdateUserInformation: %v", err)
			}
			if err := client.DeleteCredential(ctx, tok, creds[1].CredentialID.ID); err != nil {
				t.Fatalf("DeleteCredential: %v", err)
			}

			// CTAP 2.1 Bio Enrollment
			if sensor, err := client.GetFingerprintSensorInfo(ctx); err != nil || sensor.MaxCaptureSamplesRequired != 2 {
				t.Fatalf("GetFingerprintSensorInfo = (%+v, %v)", sensor, err)
			}
			s1, err := client.EnrollBegin(ctx, tok, 10000)
			if err != nil || len(s1.TemplateID) == 0 {
				t.Fatalf("EnrollBegin = (%+v, %v)", s1, err)
			}
			if _, err := client.EnrollCaptureNextSample(ctx, tok, s1.TemplateID, 10000); err != nil {
				t.Fatalf("EnrollCaptureNextSample: %v", err)
			}
			if err := client.SetBioFriendlyName(ctx, tok, s1.TemplateID, "Right Index"); err != nil {
				t.Fatalf("SetBioFriendlyName: %v", err)
			}
			tmpls, err := client.EnumerateEnrollments(ctx, tok)
			if err != nil || len(tmpls) != 1 || tmpls[0].FriendlyName != "Right Index" {
				t.Fatalf("EnumerateEnrollments = (%+v, %v)", tmpls, err)
			}
			if err := client.RemoveEnrollment(ctx, tok, s1.TemplateID); err != nil {
				t.Fatalf("RemoveEnrollment: %v", err)
			}

			// CTAP 2.1 Large Blobs (chunked write & SHA-256 verified read)
			wantBlob := bytes.Repeat([]byte("large-blob-data!"), 40)
			if err := client.SetLargeBlobs(ctx, tok, wantBlob); err != nil {
				t.Fatalf("SetLargeBlobs: %v", err)
			}
			gotBlob, err := client.GetLargeBlobs(ctx)
			if err != nil || !bytes.Equal(gotBlob, wantBlob) {
				t.Fatalf("GetLargeBlobs mismatch: len=%d err=%v", len(gotBlob), err)
			}

			// CTAP 2.1 / 2.3 Authenticator Config
			if err := client.EnableEnterpriseAttestation(ctx, tok); err != nil {
				t.Fatalf("EnableEnterpriseAttestation: %v", err)
			}
			if err := client.ToggleAlwaysUV(ctx, tok); err != nil {
				t.Fatalf("ToggleAlwaysUV: %v", err)
			}
			if err := client.SetPINComplexityPolicy(ctx, tok, 6, true, true); err != nil {
				t.Fatalf("SetPINComplexityPolicy: %v", err)
			}
			if err := client.EnableLongTouchForReset(ctx, tok); err != nil {
				t.Fatalf("EnableLongTouchForReset: %v", err)
			}
			info2, err := client.GetInfo(ctx)
			if err != nil || !info2.Options["ep"] || !info2.Options["alwaysUv"] || info2.MinPINLength != 6 ||
				info2.PINComplexityPolicy == nil || !*info2.PINComplexityPolicy || !info2.LongTouchForReset {
				t.Fatalf("unexpected info after CTAP 2.1/2.3 config: %+v", info2)
			}
		})
	}
}

func TestCTAP23Features(t *testing.T) {
	ctx := context.Background()
	auth := ctaptest.New()
	hidSvc := hidtest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw-ctap23",
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "CTAP 2.3 YubiKey 5.8",
	}, auth.HIDHandler())

	dev, err := hid.Open("/dev/hidraw-ctap23")
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ctap.OpenHID(ctx, dev)
	if err != nil {
		t.Fatal(err)
	}
	client := ctap.New(tr)
	defer func() { _ = client.Close() }()

	// 1. Verify CTAP 2.3 GetInfo fields.
	info1, err := client.GetInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !info1.SupportsCTAP23() || !info1.SupportsPersistentAuthToken() {
		t.Fatalf("expected CTAP 2.3 + PPUAT support: %+v", info1)
	}
	if !info1.SupportsConfigCommand(ctap.ConfigCmdEnableLongTouchForReset) {
		t.Fatalf("expected enableLongTouchForReset in authenticatorConfigCommands: %v", info1.AuthenticatorConfigCommands)
	}
	if info1.PINComplexityPolicyURLString() != "https://yubi.co/pin" {
		t.Fatalf("PINComplexityPolicyURLString = %q", info1.PINComplexityPolicyURLString())
	}

	// 2. Acquire Persistent PIN/UV Auth Token (PPUAT) with PCMR permission (0x40).
	if err := client.SetPIN(ctx, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	ppuat, err := client.GetPersistentPINToken(ctx, []byte("123456"))
	if err != nil {
		t.Fatalf("GetPersistentPINToken: %v", err)
	}
	defer ppuat.Clear()

	// Wrap raw PPUAT bytes to verify persistence across sessions.
	reused := ctap.NewPersistentPINToken(ppuat.Token)
	defer reused.Clear()

	// Decrypt encIdentifier & encCredStoreState across two GetInfo calls:
	// raw ciphertexts rotate IVs, while decrypted values remain stable!
	info2, err := client.GetInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(info1.EncIdentifier, info2.EncIdentifier) {
		t.Fatalf("expected encIdentifier IV to rotate on each GetInfo")
	}
	id1, err := info1.DecryptIdentifier(reused.Token)
	if err != nil {
		t.Fatalf("DecryptIdentifier(1): %v", err)
	}
	id2, err := reused.DecryptIdentifier(info2.EncIdentifier)
	if err != nil {
		t.Fatalf("DecryptIdentifier(2): %v", err)
	}
	if !bytes.Equal(id1, id2) || len(id1) != 16 {
		t.Fatalf("decrypted device identifier mismatch: %x vs %x", id1, id2)
	}

	st1, err := info1.DecryptCredStoreState(reused.Token)
	if err != nil {
		t.Fatalf("DecryptCredStoreState(1): %v", err)
	}
	st2, err := reused.DecryptCredStoreState(info2.EncCredStoreState)
	if err != nil {
		t.Fatalf("DecryptCredStoreState(2): %v", err)
	}
	if !bytes.Equal(st1, st2) {
		t.Fatalf("credStoreState changed without credential mutation: %x vs %x", st1, st2)
	}

	// Read-only credential management works with PPUAT, while writes are rejected with 0x40!
	meta, err := client.CredentialMetadata(ctx, reused)
	if err != nil || meta.ExistingResidentCredentials != 1 {
		t.Fatalf("CredentialMetadata with PPUAT = (%+v, %v)", meta, err)
	}
	creds, err := client.ListCredentials(ctx, reused)
	if err != nil || len(creds) != 1 {
		t.Fatalf("ListCredentials with PPUAT = (%d, %v)", len(creds), err)
	}
	if err := client.DeleteCredential(ctx, reused, creds[0].CredentialID.ID); err != ctap.StatusError(ctap.StatusUnauthorizedPermission) {
		t.Fatalf("DeleteCredential with PPUAT = %v, want StatusUnauthorizedPermission", err)
	}

	// 3. MakeCredential with CTAP 2.3 attestationFormatsPreference, hmac-secret-mc (2 salts),
	// thirdPartyPayment, and pinComplexityPolicy!
	cdh := sha256.Sum256([]byte(`{"type":"webauthn.create","ctap":"2.3"}`))
	salt1 := sha256.Sum256([]byte("vault-key-v1"))
	salt2 := sha256.Sum256([]byte("vault-key-v2"))
	mc, err := client.MakeCredential(ctx, ctap.MakeCredentialRequest{
		ClientDataHash:               cdh[:],
		RP:                           ctap.RelyingParty{ID: "pay.example", Name: "Pay Example"},
		User:                         ctap.UserEntity{ID: []byte("uid-pay"), Name: "carol", DisplayName: "Carol"},
		Options:                      map[string]bool{"rk": true},
		AttestationFormatsPreference: []string{"fido-u2f", "packed"},
		Extensions: map[string]any{
			"thirdPartyPayment":   true,
			"pinComplexityPolicy": true,
		},
		HMACSecret: &ctap.HMACSecretInput{Salt1: salt1[:], Salt2: salt2[:]},
	})
	if err != nil {
		t.Fatalf("MakeCredential(CTAP 2.3): %v", err)
	}
	defer mc.HMACSecret.Clear()
	if mc.Format != "fido-u2f" {
		t.Fatalf("AttestationFormatsPreference ignored: fmt=%q, want fido-u2f", mc.Format)
	}
	if mc.HMACSecret == nil || len(mc.HMACSecret.Output1) != 32 || len(mc.HMACSecret.Output2) != 32 {
		t.Fatalf("expected 2x32-byte hmac-secret-mc outputs, got %+v", mc.HMACSecret)
	}
	ad, err := ctap.ParseAuthData(mc.AuthData)
	if err != nil {
		t.Fatalf("ParseAuthData: %v", err)
	}
	if ad.CredentialPublicKey == nil {
		t.Fatalf("expected parsed COSE public key in authData")
	}
	if tpp, _ := ad.Extensions["thirdPartyPayment"].(bool); !tpp {
		t.Fatalf("expected thirdPartyPayment=true in authData extensions: %+v", ad.Extensions)
	}

	// Verify credStoreState changed after credential creation!
	info3, err := client.GetInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st3, err := info3.DecryptCredStoreState(reused.Token)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(st1, st3) {
		t.Fatalf("expected credStoreState to change after MakeCredential")
	}

	// Verify thirdPartyPayment flag is reflected in credential enumeration via PPUAT!
	creds2, err := client.ListCredentials(ctx, reused)
	if err != nil {
		t.Fatal(err)
	}
	foundTPP := false
	for _, cr := range creds2 {
		if cr.RP.ID == "pay.example" && cr.ThirdPartyPayment {
			foundTPP = true
		}
	}
	if !foundTPP {
		t.Fatalf("expected thirdPartyPayment=true in ListCredentials for pay.example")
	}

	// 4. GetAssertion with hmac-secret returns the EXACT SAME PRF outputs as hmac-secret-mc!
	asserts, err := client.GetAssertion(ctx, ctap.GetAssertionRequest{
		RPID:           "pay.example",
		ClientDataHash: cdh[:],
		HMACSecret:     &ctap.HMACSecretInput{Salt1: salt1[:], Salt2: salt2[:]},
	})
	if err != nil || len(asserts) != 1 || asserts[0].HMACSecret == nil {
		t.Fatalf("GetAssertion(hmac-secret) = (%+v, %v)", asserts, err)
	}
	defer asserts[0].HMACSecret.Clear()
	if !bytes.Equal(asserts[0].HMACSecret.Output1, mc.HMACSecret.Output1) ||
		!bytes.Equal(asserts[0].HMACSecret.Output2, mc.HMACSecret.Output2) {
		t.Fatalf("hmac-secret output mismatch between MakeCredential (hmac-secret-mc) and GetAssertion")
	}
}

func TestCTAP21PreviewAutomaticFallback(t *testing.T) {
	ctx := context.Background()
	auth := ctaptest.New()
	auth.SetVersions(ctap.VersionFIDO20, ctap.VersionFIDO21Pre)

	hidSvc := hidtest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw-pre",
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "CTAP 2.1-PRE Token",
	}, auth.HIDHandler())

	dev, err := hid.Open("/dev/hidraw-pre")
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ctap.OpenHID(ctx, dev)
	if err != nil {
		t.Fatal(err)
	}
	client := ctap.New(tr)
	defer func() { _ = client.Close() }()

	if err := client.SetPIN(ctx, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	tok, err := client.GetPINToken(ctx, []byte("123456"), ctap.PermCredentialManagement, "")
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Clear()
	// Automatically uses 0x41 (CTAP 2.1-PRE credMgmt) instead of 0x0A!
	creds, err := client.ListCredentials(ctx, tok)
	if err != nil || len(creds) != 1 {
		t.Fatalf("CTAP 2.1-PRE ListCredentials = (%+v, %v)", creds, err)
	}
}

func TestPQC_MLDSA_AndCompoundAttestation(t *testing.T) {
	ctx := context.Background()
	auth := ctaptest.New()
	hidSvc := hidtest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw-pqc",
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "PQC CTAP 2.3 Authenticator",
	}, auth.HIDHandler())

	dev, err := hid.Open("/dev/hidraw-pqc")
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ctap.OpenHID(ctx, dev)
	if err != nil {
		t.Fatal(err)
	}
	client := ctap.New(tr)
	defer func() { _ = client.Close() }()

	if err := client.SetPIN(ctx, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	tok, err := client.GetPINToken(ctx, []byte("123456"), ctap.PermMakeCredential|ctap.PermGetAssertion|ctap.PermCredentialManagement, "")
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Clear()

	// Verify GetInfo advertises ML-DSA algorithms and compound attestation.
	info, err := client.GetInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var hasMLDSA65 bool
	for _, a := range info.Algorithms {
		if a.Alg == ctap.COSEAlgMLDSA65 {
			hasMLDSA65 = true
		}
	}
	if !hasMLDSA65 {
		t.Fatalf("expected ML-DSA-65 (-49) in GetInfo algorithms: %+v", info.Algorithms)
	}

	// Test ML-DSA-44 (-48), ML-DSA-65 (-49), ML-DSA-87 (-50), plus RFC 9864 ESP256 (-9) & Ed25519 (-19).
	cases := []struct {
		name      string
		alg       int
		wantName  string
		wantKty   int
		wantPKLen int
	}{
		{"mldsa44", ctap.COSEAlgMLDSA44, "ML-DSA-44", ctap.COSEKeyTypeAKP, 1312},
		{"mldsa65", ctap.COSEAlgMLDSA65, "ML-DSA-65", ctap.COSEKeyTypeAKP, 1952},
		{"mldsa87", ctap.COSEAlgMLDSA87, "ML-DSA-87", ctap.COSEKeyTypeAKP, 2592},
		{"esp256", ctap.COSEAlgESP256, "ESP256", ctap.COSEKeyTypeEC2, 0},
		{"ed25519", ctap.COSEAlgEd25519, "Ed25519", ctap.COSEKeyTypeOKP, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rpID := tc.name + ".pqc.example"
			cdh := sha256.Sum256([]byte("pqc-reg-" + tc.name))
			mc, err := client.MakeCredential(ctx, ctap.MakeCredentialRequest{
				ClientDataHash:               cdh[:],
				RP:                           ctap.RelyingParty{ID: rpID, Name: rpID},
				User:                         ctap.UserEntity{ID: []byte("u-" + tc.name), Name: tc.name},
				PubKeyCredParams:             []ctap.PubKeyCredParam{{Type: "public-key", Alg: tc.alg}},
				Options:                      map[string]bool{"rk": true},
				AttestationFormatsPreference: []string{"compound", "packed"},
			})
			if err != nil {
				t.Fatalf("MakeCredential(%s): %v", tc.name, err)
			}
			if mc.Format != "compound" || len(mc.CompoundAttStmt) != 2 {
				t.Fatalf("expected compound attestation with 2 sub-statements, got fmt=%q sub=%d", mc.Format, len(mc.CompoundAttStmt))
			}

			ad, err := ctap.ParseAuthData(mc.AuthData)
			if err != nil || ad.CredentialPublicKey == nil {
				t.Fatalf("ParseAuthData: %v", err)
			}
			pk := ad.CredentialPublicKey
			if pk.Algorithm != tc.alg || pk.AlgorithmName() != tc.wantName || pk.KeyType != tc.wantKty {
				t.Fatalf("COSEKey = (kty=%d alg=%d %q), want (kty=%d alg=%d %q)",
					pk.KeyType, pk.Algorithm, pk.AlgorithmName(),
					tc.wantKty, tc.alg, tc.wantName)
			}
			if tc.wantPKLen > 0 && len(pk.Pub) != tc.wantPKLen {
				t.Fatalf("AKP pub len = %d, want %d", len(pk.Pub), tc.wantPKLen)
			}
			if _, err := pk.CryptoPublicKey(); err != nil {
				t.Fatalf("CryptoPublicKey(%s): %v", tc.name, err)
			}

			// Request an assertion and cryptographically verify the real signature!
			assertCDH := sha256.Sum256([]byte("pqc-assert-" + tc.name))
			asserts, err := client.GetAssertion(ctx, ctap.GetAssertionRequest{
				RPID:           rpID,
				ClientDataHash: assertCDH[:],
			})
			if err != nil || len(asserts) != 1 {
				t.Fatalf("GetAssertion(%s) = (%d, %v)", tc.name, len(asserts), err)
			}
			signed := append(bytes.Clone(asserts[0].AuthData), assertCDH[:]...)
			if err := pk.Verify(signed, asserts[0].Signature); err != nil {
				t.Fatalf("Verify(%s) failed: %v", tc.name, err)
			}
		})
	}

	// Verify ParseCOSEAlg round-trip for PQC and RFC 9864 names.
	for name, want := range map[string]int{
		"mldsa44":   ctap.COSEAlgMLDSA44,
		"ML-DSA-65": ctap.COSEAlgMLDSA65,
		"ml-dsa-87": ctap.COSEAlgMLDSA87,
		"esp256":    ctap.COSEAlgESP256,
		"ed25519":   ctap.COSEAlgEd25519,
	} {
		got, err := ctap.ParseCOSEAlg(name)
		if err != nil || got != want {
			t.Fatalf("ParseCOSEAlg(%q) = (%d, %v), want %d", name, got, err, want)
		}
	}
}
