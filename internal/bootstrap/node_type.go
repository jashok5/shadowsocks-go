package bootstrap

import (
	"context"
	"fmt"
	"strings"

	"github.com/jashok5/shadowsocks-go/internal/api"
	"github.com/jashok5/shadowsocks-go/internal/config"
	"github.com/jashok5/shadowsocks-go/internal/model"
	"go.uber.org/zap"
)

func ResolveRuntimeDriver(ctx context.Context, cfg config.Config, apiClient *api.Client, log *zap.Logger) (string, model.NodeInfo, error) {
	driver := strings.ToLower(strings.TrimSpace(cfg.RT.Driver))
	if driver == "" {
		driver = "auto"
	}
	if driver == "atp" {
		nodeInfo, err := apiClient.GetNodeInfo(ctx)
		if err != nil {
			return "", model.NodeInfo{}, err
		}
		if nodeInfo.Sort != 16 {
			return "", nodeInfo, fmt.Errorf("runtime driver %q does not support node sort=%d", driver, nodeInfo.Sort)
		}
		return driver, nodeInfo, nil
	}
	nodeInfo, err := apiClient.GetNodeInfo(ctx)
	if err != nil {
		return "", model.NodeInfo{}, err
	}
	resolved := driver
	switch nodeInfo.Sort {
	case 0:
		if driver == "auto" {
			resolved = "ss-auto"
		} else if driver != "ss" && driver != "ssr" {
			return "", nodeInfo, fmt.Errorf("runtime driver %q does not support node sort=%d", driver, nodeInfo.Sort)
		}
	case 11, 12, 13, 14:
		if driver == "auto" {
			resolved = "ssr"
		} else if driver != "ssr" {
			return "", nodeInfo, fmt.Errorf("runtime driver %q does not support node sort=%d", driver, nodeInfo.Sort)
		}
	case 15:
		if driver == "auto" {
			resolved = "vless"
		} else if driver != "vless" {
			return "", nodeInfo, fmt.Errorf("runtime driver %q does not support node sort=%d", driver, nodeInfo.Sort)
		}
	case 16:
		if driver == "auto" {
			resolved = "atp"
		} else if driver != "atp" {
			return "", nodeInfo, fmt.Errorf("runtime driver %q does not support node sort=%d", driver, nodeInfo.Sort)
		}
	case 17:
		if driver == "auto" {
			resolved = "hy2"
		} else if driver != "hy2" {
			return "", nodeInfo, fmt.Errorf("runtime driver %q does not support node sort=%d", driver, nodeInfo.Sort)
		}
	case 18:
		if driver == "auto" {
			resolved = "anytls"
		} else if driver != "anytls" {
			return "", nodeInfo, fmt.Errorf("runtime driver %q does not support node sort=%d", driver, nodeInfo.Sort)
		}
	default:
		return "", nodeInfo, fmt.Errorf("unsupported node sort=%d for runtime driver %q", nodeInfo.Sort, driver)
	}
	log.Info("runtime driver resolved by node sort",
		zap.Int("node_id", cfg.Node.ID),
		zap.Int("node_sort", nodeInfo.Sort),
		zap.String("runtime_driver", resolved),
	)
	return resolved, nodeInfo, nil
}
