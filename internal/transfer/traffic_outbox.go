package transfer

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jashok5/shadowsocks-go/internal/model"
)

type trafficReport struct {
	ID      string                     `json:"id"`
	Payload []model.UserTraffic        `json:"payload"`
	Cursors map[int]model.PortTransfer `json:"cursors"`
}

type trafficOutboxState struct {
	LastTraffic map[int]model.PortTransfer `json:"last_traffic"`
	Pending     *trafficReport             `json:"pending,omitempty"`
}

type trafficOutbox struct {
	path  string
	state trafficOutboxState
}

func newTrafficOutbox(path string) (*trafficOutbox, error) {
	outbox := &trafficOutbox{path: path, state: trafficOutboxState{LastTraffic: make(map[int]model.PortTransfer)}}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil && len(data) != 0 {
		if err := json.Unmarshal(data, &outbox.state); err != nil {
			return nil, fmt.Errorf("decode traffic outbox: %w", err)
		}
	}
	if outbox.state.LastTraffic == nil {
		outbox.state.LastTraffic = make(map[int]model.PortTransfer)
	}
	return outbox, nil
}

func (o *trafficOutbox) save() error {
	if err := os.MkdirAll(filepath.Dir(o.path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(o.state)
	if err != nil {
		return err
	}
	tmp := o.path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err = file.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, o.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func newTrafficReportID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}
