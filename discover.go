package ctap

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/pcsc"
)

// TransportKind identifies how an authenticator is connected.
type TransportKind string

const (
	TransportAuto TransportKind = "auto"
	TransportHID  TransportKind = "hid"
	TransportNFC  TransportKind = "nfc"
)

// DeviceDescriptor describes a discovered USB HID or PC/SC NFC FIDO authenticator.
type DeviceDescriptor struct {
	Index        int           `json:"index"`
	Transport    TransportKind `json:"transport"`
	Path         string        `json:"path"`
	Name         string        `json:"name"`
	Manufacturer string        `json:"manufacturer,omitempty"`
	VendorID     uint16        `json:"vendor_id,omitempty"`
	ProductID    uint16        `json:"product_id,omitempty"`
	Serial       string        `json:"serial,omitempty"`
}

// DiscoverOptions controls [Discover].
type DiscoverOptions struct {
	Transport TransportKind // auto (default), hid, or nfc
}

// Discover enumerates all attached FIDO authenticators over USB HID and/or PC/SC NFC.
func Discover(ctx context.Context, opts DiscoverOptions) ([]DeviceDescriptor, error) {
	kind := opts.Transport
	if kind == "" {
		kind = TransportAuto
	}

	var out []DeviceDescriptor
	idx := 0

	if kind == TransportAuto || kind == TransportHID {
		devs, err := hid.EnumerateFIDO()
		if err != nil && !errors.Is(err, hid.ErrUnsupported) {
			if kind == TransportHID {
				return nil, err
			}
		} else {
			for _, d := range devs {
				name := d.Product
				if name == "" {
					name = d.Path
				}
				out = append(out, DeviceDescriptor{
					Index:        idx,
					Transport:    TransportHID,
					Path:         d.Path,
					Name:         name,
					Manufacturer: d.Manufacturer,
					VendorID:     d.VendorID,
					ProductID:    d.ProductID,
					Serial:       d.Serial,
				})
				idx++
			}
		}
	}

	if kind == TransportAuto || kind == TransportNFC {
		readers, err := pcsc.ReadersContext(ctx)
		if err != nil && !errors.Is(err, pcsc.ErrNoReadersAvailable) {
			if kind == TransportNFC {
				return nil, err
			}
		} else {
			for _, r := range readers {
				conn, err := r.Connect(ctx)
				if err != nil {
					continue
				}
				var hasFIDO bool
				_ = conn.Transact(ctx, func(tx *pcsc.Tx) error {
					if _, serr := SelectISO7816(ctx, tx); serr == nil {
						hasFIDO = true
					}
					return nil
				})
				_ = conn.Close()
				if hasFIDO {
					out = append(out, DeviceDescriptor{
						Index:     idx,
						Transport: TransportNFC,
						Path:      string(r),
						Name:      string(r),
					})
					idx++
				}
			}
		}
	}

	return out, nil
}

// SelectDevice chooses a single [DeviceDescriptor] matching selector (empty
// requires a unique authenticator; otherwise matches 0-based index, exact path,
// or case-insensitive substring of path/name/serial).
func SelectDevice(devs []DeviceDescriptor, selector string) (DeviceDescriptor, error) {
	if len(devs) == 0 {
		return DeviceDescriptor{}, ErrNotFound
	}
	sel := strings.TrimSpace(selector)
	if sel == "" {
		if len(devs) == 1 {
			return devs[0], nil
		}
		return DeviceDescriptor{}, fmt.Errorf("ctap: %d authenticators found; specify --device by index, path, or name", len(devs))
	}
	if n, err := strconv.Atoi(sel); err == nil && n >= 0 && n < len(devs) {
		return devs[n], nil
	}
	for _, d := range devs {
		if d.Path == sel || strings.EqualFold(d.Name, sel) {
			return d, nil
		}
	}
	low := strings.ToLower(sel)
	var matches []DeviceDescriptor
	for _, d := range devs {
		if strings.Contains(strings.ToLower(d.Path), low) ||
			strings.Contains(strings.ToLower(d.Name), low) ||
			(d.Serial != "" && strings.Contains(strings.ToLower(d.Serial), low)) {
			matches = append(matches, d)
		}
	}
	switch len(matches) {
	case 0:
		return DeviceDescriptor{}, fmt.Errorf("%w: no authenticator matches %q", ErrNotFound, selector)
	case 1:
		return matches[0], nil
	default:
		return DeviceDescriptor{}, fmt.Errorf("ctap: %q matches %d authenticators; be more specific", selector, len(matches))
	}
}

// OpenDescriptor connects to desc (over USB CTAPHID or PC/SC ISO 7816-4) and
// returns a ready [Client]. Call Close when finished.
func OpenDescriptor(ctx context.Context, desc DeviceDescriptor, hidOpts ...HIDOption) (*Client, error) {
	switch desc.Transport {
	case TransportHID:
		dev, err := hid.Open(desc.Path)
		if err != nil {
			return nil, err
		}
		tr, err := OpenHID(ctx, dev, hidOpts...)
		if err != nil {
			_ = dev.Close()
			return nil, err
		}
		return New(tr), nil

	case TransportNFC:
		conn, err := pcsc.Reader(desc.Path).Connect(ctx)
		if err != nil {
			return nil, err
		}
		tr, err := SelectISO7816(ctx, pcscConnTransmitter{conn: conn})
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		tr.SetCloser(conn)
		return New(tr), nil

	default:
		return nil, fmt.Errorf("ctap: unknown transport %q", desc.Transport)
	}
}

// WithDescriptor opens desc (inside a single atomic PC/SC transaction for NFC,
// or an open CTAPHID channel for USB HID), runs fn, and closes cleanly.
func WithDescriptor(ctx context.Context, desc DeviceDescriptor, fn func(*Client) error, hidOpts ...HIDOption) error {
	switch desc.Transport {
	case TransportHID:
		c, err := OpenDescriptor(ctx, desc, hidOpts...)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		return fn(c)

	case TransportNFC:
		conn, err := pcsc.Reader(desc.Path).Connect(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		return conn.Transact(ctx, func(tx *pcsc.Tx) error {
			tr, err := SelectISO7816(ctx, tx)
			if err != nil {
				return err
			}
			return fn(New(tr))
		})

	default:
		return fmt.Errorf("ctap: unknown transport %q", desc.Transport)
	}
}

type pcscConnTransmitter struct {
	conn *pcsc.Conn
}

func (p pcscConnTransmitter) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	var resp []byte
	err := p.conn.Transact(ctx, func(tx *pcsc.Tx) error {
		var err error
		resp, err = tx.Transmit(ctx, command)
		return err
	})
	return resp, err
}
