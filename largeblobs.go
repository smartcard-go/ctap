package ctap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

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
