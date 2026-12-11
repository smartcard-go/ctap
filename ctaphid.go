package ctap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/smartcard-go/hid"
)

// CTAPHID framing constants (FIDO CTAP §11.2.9).
const (
	ctapHIDBroadcastCID uint32 = 0xFFFFFFFF

	ctapHIDCmdPing      byte = 0x81
	ctapHIDCmdMsg       byte = 0x83 // CTAP1 / U2F APDU
	ctapHIDCmdLock      byte = 0x84
	ctapHIDCmdInit      byte = 0x86
	ctapHIDCmdWink      byte = 0x88
	ctapHIDCmdCBOR      byte = 0x90 // CTAP2 CBOR
	ctapHIDCmdCancel    byte = 0x91
	ctapHIDCmdKeepAlive byte = 0xBB
	ctapHIDCmdError     byte = 0xBF

	// CTAPHID capability flags returned by CTAPHID_INIT.
	CapWink  byte = 0x01
	CapCBOR  byte = 0x04
	CapNoMsg byte = 0x08
)

// HIDOption configures [OpenHID].
type HIDOption func(*HIDTransport)

// WithKeepAlive registers a callback invoked whenever the authenticator sends
// CTAPHID_KEEPALIVE packets (e.g. KeepAliveUPNeeded when waiting for user touch).
func WithKeepAlive(fn func(KeepAliveStatus)) HIDOption {
	return func(t *HIDTransport) { t.onKeepAlive = fn }
}

// HIDTransport speaks FIDO CTAPHID over a [hid.Device].
type HIDTransport struct {
	mu           sync.Mutex
	dev          hid.Device
	cid          uint32
	packetSize   int
	protoVersion byte
	capabilities byte
	onKeepAlive  func(KeepAliveStatus)
}

// OpenHID opens a CTAPHID channel over dev by sending CTAPHID_INIT (0x86) on
// the broadcast CID (0xFFFFFFFF) and allocating a dedicated channel ID.
func OpenHID(ctx context.Context, dev hid.Device, opts ...HIDOption) (*HIDTransport, error) {
	if dev == nil {
		return nil, errors.New("ctap: nil hid.Device")
	}
	pktSize := dev.Info().OutputReportLen
	if pktSize < 16 {
		pktSize = 64
	}
	t := &HIDTransport{
		dev:        dev,
		cid:        ctapHIDBroadcastCID,
		packetSize: pktSize,
	}
	for _, o := range opts {
		o(t)
	}
	if err := t.initChannel(ctx); err != nil {
		return nil, err
	}
	return t, nil
}

// Capabilities returns the CTAPHID capability bitmask (CapWink, CapCBOR, CapNoMsg).
func (t *HIDTransport) Capabilities() byte { return t.capabilities }

// ProtocolVersion returns the CTAPHID protocol version (typically 2).
func (t *HIDTransport) ProtocolVersion() byte { return t.protoVersion }

func (t *HIDTransport) initChannel(ctx context.Context) error {
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	resp, err := t.exchange(ctx, ctapHIDBroadcastCID, ctapHIDCmdInit, nonce)
	if err != nil {
		return fmt.Errorf("ctap: CTAPHID_INIT: %w", err)
	}
	if len(resp) < 17 {
		return fmt.Errorf("ctap: CTAPHID_INIT response too short (%d bytes)", len(resp))
	}
	if !bytes.Equal(resp[:8], nonce) {
		return errors.New("ctap: CTAPHID_INIT nonce mismatch")
	}
	t.cid = binary.BigEndian.Uint32(resp[8:12])
	t.protoVersion = resp[12]
	t.capabilities = resp[16]
	return nil
}

// Ping sends CTAPHID_PING (0x81) with payload and verifies the echoed response.
func (t *HIDTransport) Ping(ctx context.Context, payload []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	resp, err := t.exchange(ctx, t.cid, ctapHIDCmdPing, payload)
	if err != nil {
		return err
	}
	if !bytes.Equal(resp, payload) {
		return errors.New("ctap: CTAPHID_PING payload mismatch")
	}
	return nil
}

// SendCBOR implements [Transport].
func (t *HIDTransport) SendCBOR(ctx context.Context, cmd byte, payload []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	msg := make([]byte, 1+len(payload))
	msg[0] = cmd
	copy(msg[1:], payload)
	return t.exchange(ctx, t.cid, ctapHIDCmdCBOR, msg)
}

// SendAPDU implements [Transport] using CTAPHID_MSG (0x83) for CTAP1/U2F.
func (t *HIDTransport) SendAPDU(ctx context.Context, apdu []byte) ([]byte, uint16, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.capabilities&CapNoMsg != 0 {
		return nil, 0, fmt.Errorf("%w: CTAP1/U2F (CTAPHID_MSG) disabled by authenticator", ErrUnsupported)
	}
	resp, err := t.exchange(ctx, t.cid, ctapHIDCmdMsg, apdu)
	if err != nil {
		return nil, 0, err
	}
	if len(resp) < 2 {
		return nil, 0, fmt.Errorf("ctap: truncated CTAPHID_MSG response (%d bytes)", len(resp))
	}
	sw := binary.BigEndian.Uint16(resp[len(resp)-2:])
	return resp[:len(resp)-2], sw, nil
}

// Wink implements [Transport] via CTAPHID_WINK (0x88).
func (t *HIDTransport) Wink(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.capabilities&CapWink == 0 {
		return fmt.Errorf("%w: CTAPHID_WINK not advertised", ErrUnsupported)
	}
	_, err := t.exchange(ctx, t.cid, ctapHIDCmdWink, nil)
	return err
}

// Lock acquires an exclusive CTAPHID channel lock for up to seconds (max 10s;
// 0 releases the lock early) via CTAPHID_LOCK (0x84).
func (t *HIDTransport) Lock(ctx context.Context, seconds byte) error {
	if seconds > 10 {
		return fmt.Errorf("ctap: CTAPHID_LOCK duration %ds exceeds maximum 10s", seconds)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := t.exchange(ctx, t.cid, ctapHIDCmdLock, []byte{seconds})
	return err
}

// Close closes the underlying [hid.Device].
func (t *HIDTransport) Close() error {
	return t.dev.Close()
}

func (t *HIDTransport) exchange(ctx context.Context, cid uint32, cmd byte, data []byte) ([]byte, error) {
	if len(data) > 7609 {
		return nil, fmt.Errorf("ctap: CTAPHID payload %d exceeds maximum 7609 bytes", len(data))
	}
	// 1. Write init packet (7-byte header: CID[4] | CMD[1] | BCNTH[1] | BCNTL[1]).
	initDataCap := t.packetSize - 7
	pkt := make([]byte, t.packetSize)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = cmd | 0x80
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(data)))
	written := copy(pkt[7:], data)
	if _, err := t.dev.Write(ctx, pkt); err != nil {
		return nil, fmt.Errorf("ctap: hid write init: %w", err)
	}

	// 2. Write continuation packets (5-byte header: CID[4] | SEQ[1]).
	seq := byte(0)
	for written < len(data) {
		clear(pkt)
		binary.BigEndian.PutUint32(pkt[0:4], cid)
		pkt[4] = seq & 0x7F
		n := copy(pkt[5:], data[written:])
		written += n
		seq++
		if _, err := t.dev.Write(ctx, pkt); err != nil {
			return nil, fmt.Errorf("ctap: hid write cont %d: %w", seq-1, err)
		}
	}

	// 3. Read response packets (ignoring unrelated channels and handling KEEPALIVE).
	_ = initDataCap
	inBuf := make([]byte, t.packetSize)
	for {
		n, err := t.dev.Read(ctx, inBuf)
		if err != nil {
			// Best-effort CTAPHID_CANCEL when caller cancels context during touch wait.
			if ctx.Err() != nil && cid != ctapHIDBroadcastCID {
				cancelPkt := make([]byte, t.packetSize)
				binary.BigEndian.PutUint32(cancelPkt[0:4], cid)
				cancelPkt[4] = ctapHIDCmdCancel
				_, _ = t.dev.Write(context.Background(), cancelPkt)
			}
			return nil, fmt.Errorf("ctap: hid read init: %w", err)
		}
		if n < 7 {
			continue
		}
		respCID := binary.BigEndian.Uint32(inBuf[0:4])
		if respCID != cid {
			continue
		}
		respCmd := inBuf[4]
		respLen := int(binary.BigEndian.Uint16(inBuf[5:7]))

		if respCmd == ctapHIDCmdKeepAlive {
			if t.onKeepAlive != nil && respLen >= 1 && n >= 8 {
				t.onKeepAlive(KeepAliveStatus(inBuf[7]))
			}
			continue
		}
		if respCmd == ctapHIDCmdError {
			var code byte
			if respLen >= 1 && n >= 8 {
				code = inBuf[7]
			}
			return nil, StatusError(code)
		}
		if respCmd != (cmd | 0x80) {
			return nil, fmt.Errorf("ctap: unexpected CTAPHID response cmd 0x%02X (want 0x%02X)", respCmd, cmd|0x80)
		}

		out := make([]byte, 0, respLen)
		take := min(respLen, n-7)
		out = append(out, inBuf[7:7+take]...)

		expectSeq := byte(0)
		for len(out) < respLen {
			n, err := t.dev.Read(ctx, inBuf)
			if err != nil {
				return nil, fmt.Errorf("ctap: hid read cont %d: %w", expectSeq, err)
			}
			if n < 5 {
				continue
			}
			if binary.BigEndian.Uint32(inBuf[0:4]) != cid {
				continue
			}
			if inBuf[4] != expectSeq {
				return nil, fmt.Errorf("ctap: CTAPHID sequence mismatch: got %d, want %d", inBuf[4], expectSeq)
			}
			rem := min(respLen-len(out), n-5)
			out = append(out, inBuf[5:5+rem]...)
			expectSeq++
		}
		return out, nil
	}
}
