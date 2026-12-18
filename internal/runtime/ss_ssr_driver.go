package runtime

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"sync"

	"github.com/jashok5/shadowsocks-go/internal/model"
	"go.uber.org/zap"
)

type SSSSRDriver struct {
	mu    sync.Mutex
	ss    *SSDriver
	ssr   *SSRDriver
	ports map[int]Driver
}

func isSSRProtocol(protocol string) bool {
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	return protocol != "" && protocol != "origin"
}

func isMultiProtocolDriver(driver Driver) bool {
	_, ok := driver.(*SSSSRDriver)
	return ok
}

func NewSSSSRDriver(log *zap.Logger, tuning DriverTuning) *SSSSRDriver {
	return &SSSSRDriver{
		ss:    NewSSDriverWithTuning(log, tuning),
		ssr:   NewSSRDriverWithTuning(log, tuning),
		ports: make(map[int]Driver),
	}
}

func (d *SSSSRDriver) driverFor(cfg PortConfig) Driver {
	if isSSRProtocol(cfg.Protocol) {
		return d.ssr
	}
	return d.ss
}

func (d *SSSSRDriver) Start(ctx context.Context, cfg PortConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.ports[cfg.Port]; exists {
		return fmt.Errorf("port %d already started", cfg.Port)
	}
	driver := d.driverFor(cfg)
	if err := driver.Start(ctx, cfg); err != nil {
		return err
	}
	d.ports[cfg.Port] = driver
	return nil
}

func (d *SSSSRDriver) Reload(ctx context.Context, cfg PortConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	previous := d.ports[cfg.Port]
	next := d.driverFor(cfg)
	if previous == next {
		return next.Reload(ctx, cfg)
	}
	if previous != nil {
		if err := previous.Stop(ctx, cfg.Port); err != nil {
			return err
		}
	}
	if err := next.Start(ctx, cfg); err != nil {
		return err
	}
	d.ports[cfg.Port] = next
	return nil
}

func (d *SSSSRDriver) Stop(ctx context.Context, port int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	driver := d.ports[port]
	if driver == nil {
		return nil
	}
	if err := driver.Stop(ctx, port); err != nil {
		return err
	}
	delete(d.ports, port)
	return nil
}

func (d *SSSSRDriver) Snapshot(ctx context.Context) (DriverSnapshot, error) {
	ss, err := d.ss.Snapshot(ctx)
	if err != nil {
		return DriverSnapshot{}, err
	}
	ssr, err := d.ssr.Snapshot(ctx)
	if err != nil {
		return DriverSnapshot{}, err
	}
	return mergeDriverSnapshots(ss, ssr), nil
}

func (d *SSSSRDriver) Close(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	ssErr := d.ss.Close(ctx)
	ssrErr := d.ssr.Close(ctx)
	d.ports = make(map[int]Driver)
	if ssErr != nil {
		return ssErr
	}
	return ssrErr
}

func mergeDriverSnapshots(snapshots ...DriverSnapshot) DriverSnapshot {
	merged := DriverSnapshot{
		Transfer: make(map[int]model.PortTransfer), UserTransfer: make(map[int]model.PortTransfer),
		OnlineIP: make(map[int][]string), UserOnlineIP: make(map[int][]string),
		Detect: make(map[int][]int), UserDetect: make(map[int][]int),
	}
	for _, snapshot := range snapshots {
		maps.Copy(merged.Transfer, snapshot.Transfer)
		maps.Copy(merged.UserTransfer, snapshot.UserTransfer)
		maps.Copy(merged.OnlineIP, snapshot.OnlineIP)
		maps.Copy(merged.UserOnlineIP, snapshot.UserOnlineIP)
		maps.Copy(merged.Detect, snapshot.Detect)
		maps.Copy(merged.UserDetect, snapshot.UserDetect)
		merged.WrongIP = append(merged.WrongIP, snapshot.WrongIP...)
	}
	return merged
}
