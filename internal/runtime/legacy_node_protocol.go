package runtime

import (
	"context"
	"fmt"
)

type legacyNodeProtocolDriver struct {
	manager *MemoryManager
	sort    int
}

func (d *legacyNodeProtocolDriver) Sort() int {
	return d.sort
}

func (d *legacyNodeProtocolDriver) Validate(config NodeProtocolConfig) error {
	if config.Sort != d.sort || config.LegacyInput == nil {
		return fmt.Errorf("legacy protocol adapter requires node sort=%d configuration", d.sort)
	}
	return validateNodeProtocolConfig(config)
}

func (d *legacyNodeProtocolDriver) Start(ctx context.Context, config NodeProtocolConfig) error {
	return d.Apply(ctx, config)
}

func (d *legacyNodeProtocolDriver) Apply(ctx context.Context, config NodeProtocolConfig) error {
	if err := d.Validate(config); err != nil {
		return err
	}
	return d.manager.syncLegacy(ctx, *config.LegacyInput)
}

func (d *legacyNodeProtocolDriver) Stop(ctx context.Context) error {
	if d.sort == 16 {
		if atp, ok := d.manager.drv.(interface{ Close(context.Context) error }); ok {
			return atp.Close(ctx)
		}
		return nil
	}
	d.manager.mu.Lock()
	defer d.manager.mu.Unlock()
	ops := make([]reconcileOp, 0, len(d.manager.servers))
	for port := range d.manager.servers {
		ops = append(ops, reconcileOp{kind: opStop, port: port})
	}
	if err := d.manager.applyOps(ctx, ops); err != nil {
		return err
	}
	d.manager.servers = make(map[int]serverState)
	return nil
}

func (d *legacyNodeProtocolDriver) Snapshot(context.Context) (NodeProtocolSnapshot, error) {
	return NodeProtocolSnapshot{}, nil
}
