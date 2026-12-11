package ctap

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"
)

// LargeBlobEntry represents one per-credential encrypted entry in the CTAP 2.1
// large-blob array (§6.10.1).
type LargeBlobEntry struct {
	Ciphertext []byte `cbor:"1,keyasint"`
	Nonce      []byte `cbor:"2,keyasint"`
	OrigSize   uint64 `cbor:"3,keyasint"`
}

const maxLargeBlobOrigSize = 1 << 20 // 1 MiB safety limit on inflate

// DecodeLargeBlobArray decodes a serialized CBOR large-blob array payload.
func DecodeLargeBlobArray(raw []byte) ([]LargeBlobEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var entries []LargeBlobEntry
	if err := cbor.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("ctap: decode large-blob array: %w", err)
	}
	return entries, nil
}

// EncodeLargeBlobArray encodes a slice of [LargeBlobEntry] values into a CBOR array.
func EncodeLargeBlobArray(entries []LargeBlobEntry) ([]byte, error) {
	if entries == nil {
		entries = []LargeBlobEntry{}
	}
	return ctapEncMode.Marshal(entries)
}

func largeBlobAAD(origSize uint64) []byte {
	var aad [12]byte
	copy(aad[:4], "blob")
	binary.LittleEndian.PutUint64(aad[4:], origSize)
	return aad[:]
}

// EncryptLargeBlob compresses plaintext with raw DEFLATE and seals it with
// AES-256-GCM using the credential's 32-byte largeBlobKey per CTAP 2.1 §6.10.1.
func EncryptLargeBlob(key, plaintext []byte) (LargeBlobEntry, error) {
	if len(key) != 32 {
		return LargeBlobEntry{}, fmt.Errorf("ctap: largeBlobKey must be 32 bytes, got %d", len(key))
	}
	var compressed bytes.Buffer
	w, err := flate.NewWriter(&compressed, flate.BestCompression)
	if err != nil {
		return LargeBlobEntry{}, err
	}
	if _, err := w.Write(plaintext); err != nil {
		return LargeBlobEntry{}, err
	}
	if err := w.Close(); err != nil {
		return LargeBlobEntry{}, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return LargeBlobEntry{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return LargeBlobEntry{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return LargeBlobEntry{}, err
	}
	origSize := uint64(len(plaintext))
	ct := aead.Seal(nil, nonce, compressed.Bytes(), largeBlobAAD(origSize))
	return LargeBlobEntry{
		Ciphertext: ct,
		Nonce:      nonce,
		OrigSize:   origSize,
	}, nil
}

// DecryptLargeBlob authenticates, decrypts, and inflates entry using key.
func DecryptLargeBlob(key []byte, entry LargeBlobEntry) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("ctap: largeBlobKey must be 32 bytes, got %d", len(key))
	}
	if len(entry.Nonce) != 12 {
		return nil, fmt.Errorf("ctap: invalid large-blob nonce length %d", len(entry.Nonce))
	}
	if entry.OrigSize > maxLargeBlobOrigSize {
		return nil, fmt.Errorf("ctap: large-blob origSize %d exceeds limit", entry.OrigSize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	compressed, err := aead.Open(nil, entry.Nonce, entry.Ciphertext, largeBlobAAD(entry.OrigSize))
	if err != nil {
		return nil, err
	}
	r := flate.NewReader(bytes.NewReader(compressed))
	defer func() { _ = r.Close() }()
	plain, err := io.ReadAll(io.LimitReader(r, int64(entry.OrigSize)+1))
	if err != nil {
		return nil, fmt.Errorf("ctap: inflate large-blob: %w", err)
	}
	if uint64(len(plain)) != entry.OrigSize {
		return nil, fmt.Errorf("ctap: large-blob inflated size %d != origSize %d", len(plain), entry.OrigSize)
	}
	return plain, nil
}

// GetLargeBlobs reads and verifies the CTAP 2.1 serialized large-blob array
// (authenticatorLargeBlobs 0x0C) in chunks, verifying its trailing 16-byte
// truncated SHA-256 checksum per CTAP 2.1 §6.10.2.
func (c *Client) GetLargeBlobs(ctx context.Context) ([]byte, error) {
	info, err := c.info(ctx)
	if err != nil {
		return nil, err
	}
	if !info.Options["largeBlobs"] {
		return nil, ErrUnsupported
	}
	chunkSize := uint(512)
	if info.MaxMsgSize > 64 {
		chunkSize = min(info.MaxMsgSize-64, 1024)
	}

	var raw []byte
	for offset := uint(0); ; {
		var resp struct {
			Config []byte `cbor:"1,keyasint"`
		}
		if err := c.callCBOR(ctx, CmdLargeBlobs, map[int]any{
			1: chunkSize, // get
			3: offset,    // offset
		}, &resp); err != nil {
			return nil, err
		}
		raw = append(raw, resp.Config...)
		if uint(len(resp.Config)) < chunkSize {
			break
		}
		offset += uint(len(resp.Config))
	}

	if len(raw) < 16 {
		return nil, errors.New("ctap: large blob array shorter than 16-byte checksum")
	}
	payload := raw[:len(raw)-16]
	checksum := raw[len(raw)-16:]
	sum := sha256.Sum256(payload)
	if !bytes.Equal(sum[:16], checksum) {
		return nil, errors.New("ctap: large blob array SHA-256 checksum mismatch")
	}
	return payload, nil
}

// SetLargeBlobs writes a CTAP 2.1 large-blob array in chunks, appending the
// required 16-byte truncated SHA-256 checksum and authenticating each fragment
// with token (requires PermLargeBlobWrite).
func (c *Client) SetLargeBlobs(ctx context.Context, token *PINToken, payload []byte) error {
	info, err := c.info(ctx)
	if err != nil {
		return err
	}
	if !info.Options["largeBlobs"] {
		return ErrUnsupported
	}
	sum := sha256.Sum256(payload)
	full := make([]byte, len(payload)+16)
	copy(full, payload)
	copy(full[len(payload):], sum[:16])

	if info.MaxSerializedLargeBlobArray > 0 && uint(len(full)) > info.MaxSerializedLargeBlobArray {
		return fmt.Errorf("ctap: large blob (%d bytes) exceeds authenticator limit %d", len(full), info.MaxSerializedLargeBlobArray)
	}

	chunkSize := uint(512)
	if info.MaxMsgSize > 128 {
		chunkSize = min(info.MaxMsgSize-128, 1024)
	}

	for offset := uint(0); offset < uint(len(full)); {
		end := min(offset+chunkSize, uint(len(full)))
		frag := full[offset:end]
		authMsg := largeBlobAuthMessage(uint32(offset), frag)

		req := map[int]any{
			2: frag,
			3: offset,
		}
		if offset == 0 {
			req[4] = uint(len(full)) // length only on first fragment
		}
		if token != nil {
			req[5] = token.Authenticate(authMsg)
			req[6] = token.Protocol
		}
		if err := c.callCBOR(ctx, CmdLargeBlobs, req, nil); err != nil {
			return err
		}
		offset = end
	}
	return nil
}

// GetLargeBlobForKey reads the large-blob array and returns the decrypted
// per-credential entry encrypted under key (or [ErrNotFound] if absent).
func (c *Client) GetLargeBlobForKey(ctx context.Context, key []byte) ([]byte, error) {
	raw, err := c.GetLargeBlobs(ctx)
	if err != nil {
		return nil, err
	}
	entries, err := DecodeLargeBlobArray(raw)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if plain, err := DecryptLargeBlob(key, entry); err == nil {
			return plain, nil
		}
	}
	return nil, ErrNotFound
}

// SetLargeBlobForKey encrypts plaintext under key and stores (or replaces) the
// matching per-credential entry in the authenticator's large-blob array.
func (c *Client) SetLargeBlobForKey(ctx context.Context, token *PINToken, key, plaintext []byte) error {
	raw, err := c.GetLargeBlobs(ctx)
	if err != nil {
		return err
	}
	entries, err := DecodeLargeBlobArray(raw)
	if err != nil {
		return err
	}
	kept := make([]LargeBlobEntry, 0, len(entries)+1)
	for _, entry := range entries {
		if _, err := DecryptLargeBlob(key, entry); err != nil {
			kept = append(kept, entry)
		}
	}
	fresh, err := EncryptLargeBlob(key, plaintext)
	if err != nil {
		return err
	}
	kept = append(kept, fresh)
	encoded, err := EncodeLargeBlobArray(kept)
	if err != nil {
		return err
	}
	return c.SetLargeBlobs(ctx, token, encoded)
}

// DeleteLargeBlobForKey removes any per-credential large-blob entry decryptable
// under key from the authenticator's large-blob array.
func (c *Client) DeleteLargeBlobForKey(ctx context.Context, token *PINToken, key []byte) error {
	raw, err := c.GetLargeBlobs(ctx)
	if err != nil {
		return err
	}
	entries, err := DecodeLargeBlobArray(raw)
	if err != nil {
		return err
	}
	kept := make([]LargeBlobEntry, 0, len(entries))
	removed := false
	for _, entry := range entries {
		if _, err := DecryptLargeBlob(key, entry); err == nil {
			removed = true
			continue
		}
		kept = append(kept, entry)
	}
	if !removed {
		return ErrNotFound
	}
	encoded, err := EncodeLargeBlobArray(kept)
	if err != nil {
		return err
	}
	return c.SetLargeBlobs(ctx, token, encoded)
}

func largeBlobAuthMessage(offset uint32, frag []byte) []byte {
	// CTAP 2.1 §6.10.3: 32 x 0xFF || 0x0C || 0x00 || uint32le(offset) || SHA-256(frag)
	msg := make([]byte, 32+2+4+32)
	for i := range 32 {
		msg[i] = 0xFF
	}
	msg[32] = CmdLargeBlobs
	msg[33] = 0x00
	binary.LittleEndian.PutUint32(msg[34:38], offset)
	h := sha256.Sum256(frag)
	copy(msg[38:], h[:])
	return msg
}
