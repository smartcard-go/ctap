package ctap

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/smartcard-go/iso7816"
)

// NFCTransport speaks CTAP1 (U2F) and CTAP2 (CBOR) over ISO/IEC 7816-4
// (NFC or CCID smart card readers via smartcard-go/iso7816).
type NFCTransport struct {
	ch           *iso7816.Channel
	closer       io.Closer
	onKeepAlive  func(KeepAliveStatus)
	pollInterval time.Duration
}

// SelectISO7816 selects the FIDO/CTAP application (A0 00 00 06 47 2F 00 01) on
// transmitter t and returns an [NFCTransport]. Extended-length APDUs are
// enabled automatically.
func SelectISO7816(ctx context.Context, t iso7816.Transmitter, opts ...iso7816.Option) (*NFCTransport, error) {
	chOpts := append([]iso7816.Option{iso7816.WithExtendedLength()}, opts...)
	ch := iso7816.NewChannel(t, chOpts...)
	if _, err := ch.Send(ctx, iso7816.Select(FIDO2AID)); err != nil {
		if errors.Is(err, iso7816.ErrFileNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("ctap: select FIDO applet: %w", err)
	}
	return &NFCTransport{ch: ch, pollInterval: 100 * time.Millisecond}, nil
}

// SetCloser attaches an optional io.Closer (such as a *pcsc.Conn) released when Close is called.
func (t *NFCTransport) SetCloser(c io.Closer) { t.closer = c }

// SetKeepAlive registers a callback invoked when an ISO 7816-4 authenticator
// returns SW=9100 keep-alive status updates during long-running operations.
func (t *NFCTransport) SetKeepAlive(fn func(KeepAliveStatus)) { t.onKeepAlive = fn }

// SetPollInterval overrides the polling interval for NFCCTAP_GETRESPONSE (default 100ms).
func (t *NFCTransport) SetPollInterval(d time.Duration) { t.pollInterval = d }

const statusNFCKeepAlive iso7816.Status = 0x9100

// SendCBOR implements [Transport] using ISO 7816-4 NFCCTAP_MSG (CLA=0x80 INS=0x10)
// and automatic NFCCTAP_GETRESPONSE (INS=0x11) keep-alive polling on SW=9100.
func (t *NFCTransport) SendCBOR(ctx context.Context, cmd byte, payload []byte) ([]byte, error) {
	data := make([]byte, 1+len(payload))
	data[0] = cmd
	copy(data[1:], payload)
	resp, err := t.ch.Send(ctx, iso7816.Command{
		CLA:  0x80,
		INS:  0x10,
		P1:   0x00,
		P2:   0x00,
		Data: data,
		Ne:   iso7816.MaxNe,
	})
	if err == nil {
		return resp.Data, nil
	}
	st, isISO := errors.AsType[iso7816.Status](err)
	if !isISO || st != statusNFCKeepAlive {
		return nil, fmt.Errorf("ctap: NFC CBOR 0x%02X: %w", cmd, err)
	}

	interval := t.pollInterval
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	for {
		if t.onKeepAlive != nil {
			ks := KeepAliveProcessing
			if len(resp.Data) >= 1 {
				ks = KeepAliveStatus(resp.Data[0])
			}
			t.onKeepAlive(ks)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			// Best-effort CTAP 2.1 §11.3.4 cancel (NFCCTAP_GETRESPONSE P1=0x11).
			_, _ = t.ch.Send(context.Background(), iso7816.Command{
				CLA: 0x80, INS: 0x11, P1: 0x11, P2: 0x00, Ne: iso7816.MaxNe,
			})
			return nil, ctx.Err()
		case <-timer.C:
		}
		resp, err = t.ch.Send(ctx, iso7816.Command{
			CLA: 0x80, INS: 0x11, P1: 0x00, P2: 0x00, Ne: iso7816.MaxNe,
		})
		if err == nil {
			return resp.Data, nil
		}
		st, isISO = errors.AsType[iso7816.Status](err)
		if !isISO || st != statusNFCKeepAlive {
			return nil, fmt.Errorf("ctap: NFC CBOR 0x%02X: %w", cmd, err)
		}
	}
}

// SendAPDU implements [Transport] for CTAP1 / FIDO U2F raw APDUs over ISO 7816-4.
func (t *NFCTransport) SendAPDU(ctx context.Context, apdu []byte) ([]byte, uint16, error) {
	cmd, err := iso7816.ParseCommand(apdu)
	if err != nil {
		return nil, 0, fmt.Errorf("ctap: parse APDU: %w", err)
	}
	resp, err := t.ch.Send(ctx, cmd)
	if err != nil {
		if status, ok := errors.AsType[iso7816.Status](err); ok {
			return resp.Data, uint16(status), nil
		}
		return nil, 0, err
	}
	return resp.Data, 0x9000, nil
}

// Wink is not supported at the ISO 7816-4 NFC layer; Client.Wink falls back to Selection.
func (t *NFCTransport) Wink(context.Context) error {
	return ErrUnsupported
}

// Close releases any attached closer.
func (t *NFCTransport) Close() error {
	if t.closer != nil {
		return t.closer.Close()
	}
	return nil
}

// encodeExtendedAPDU builds a standard ISO 7816-4 extended-length APDU byte slice
// (used for CTAP1/U2F over CTAPHID_MSG and ISO 7816-4).
func encodeExtendedAPDU(cla, ins, p1, p2 byte, data []byte) []byte {
	var buf []byte
	buf = append(buf, cla, ins, p1, p2)
	if len(data) > 0 {
		buf = append(buf, 0x00)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(data)))
		buf = append(buf, l[:]...)
		buf = append(buf, data...)
		buf = append(buf, 0x00, 0x00) // Le = 65536
	} else {
		buf = append(buf, 0x00, 0x00, 0x00) // Extended Le = 65536
	}
	return buf
}
