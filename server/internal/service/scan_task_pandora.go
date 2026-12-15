package service

import (
	"fmt"

	"ManScan/server/internal/pkg/scanruntime"
)

// filterPandoraProbeTargets also applies cached exclusions before starting the scanner.
func filterPandoraProbeTargets(targets []string, results []assetDomainProbeTargetResult, state *scanruntime.State) []string {
	filtered := make(map[string]struct{})
	for _, result := range results {
		if result.PandoraFiltered {
			filtered[assetDomainPreflightTargetKey(result.Target)] = struct{}{}
		}
	}
	remaining := make([]string, 0, len(targets))
	for _, target := range targets {
		if _, ok := filtered[assetDomainPreflightTargetKey(target)]; !ok {
			remaining = append(remaining, target)
			continue
		}
		if state != nil {
			state.Append("info", "target_pandora_filtered", fmt.Sprintf("[Pandora 过滤] 目标 %q 返回 404 page not found，已跳过资产入库和后续扫描", target))
		}
	}
	return remaining
}
