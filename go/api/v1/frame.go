package v1

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

const MaxFrameSize = 8 << 20

type Framer struct {
	r  *bufio.Reader
	w  io.Writer
	mu sync.Mutex
}

func NewFramer(r io.Reader, w io.Writer) *Framer { return &Framer{r: bufio.NewReader(r), w: w} }

func (f *Framer) Read() (Envelope, error) {
	var n uint32
	if err := binary.Read(f.r, binary.BigEndian, &n); err != nil {
		return Envelope{}, err
	}
	if n == 0 || n > MaxFrameSize {
		return Envelope{}, errors.New("invalid control frame size")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(f.r, b); err != nil {
		return Envelope{}, err
	}
	var message Envelope
	if err := json.Unmarshal(b, &message); err != nil {
		return Envelope{}, err
	}
	if message.Version != ProtocolVersion {
		return Envelope{}, errors.New("unsupported protocol version")
	}
	return message, nil
}

func (f *Framer) Write(message Envelope) error {
	message.Version = ProtocolVersion
	b, err := json.Marshal(message)
	if err != nil {
		return err
	}
	if len(b) > MaxFrameSize {
		return errors.New("control frame exceeds maximum size")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := binary.Write(f.w, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err = f.w.Write(b)
	return err
}
