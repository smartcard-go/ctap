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

			// CTAP 2.0 / 2.1 / 2.2 GetInfo
			info, err := client.GetInfo(ctx)
			if err != nil {
				t.Fatalf("GetInfo: %v", err)
			}
			if !info.SupportsCTAP1() || !info.SupportsCTAP20() || !info.SupportsCTAP21() || !info.SupportsCTAP22() {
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

			// CTAP 2.1 / 2.2 Authenticator Config
			if err := client.EnableEnterpriseAttestation(ctx, tok); err != nil {
				t.Fatalf("EnableEnterpriseAttestation: %v", err)
			}
			if err := client.ToggleAlwaysUV(ctx, tok); err != nil {
				t.Fatalf("ToggleAlwaysUV: %v", err)
			}
			if err := client.SetPINComplexityPolicy(ctx, tok, 6, true, true); err != nil {
				t.Fatalf("SetPINComplexityPolicy: %v", err)
			}
			info2, err := client.GetInfo(ctx)
			if err != nil || !info2.Options["ep"] || !info2.Options["alwaysUv"] || info2.MinPINLength != 6 || info2.PINComplexityPolicy == nil || !*info2.PINComplexityPolicy {
				t.Fatalf("unexpected info after CTAP 2.1/2.2 config: %+v", info2)
			}
		})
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
