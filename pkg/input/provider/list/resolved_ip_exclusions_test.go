package list

import (
	"testing"

	"ManScan/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/stretchr/testify/require"
)

func TestExclusionsKeepDerivedIPsWhenDisabled(t *testing.T) {
	for _, ignore := range []bool{false, true} {
		hm, err := hybrid.New(hybrid.DefaultDiskOptions)
		require.NoError(t, err)
		input := &ListInputProvider{hostMap: hm, excludedHosts: make(map[string]string),
			ipOptions: &ipOptions{IPV4: true}, ignoreResolvedIPExclusions: ignore}
		t.Cleanup(input.Close)
		for _, host := range []string{"http://allowed.example.test", "http://denied.example.test", "http://192.0.2.10"} {
			meta := contextargs.NewMetaInput()
			meta.Input, meta.CustomIP = host, "192.0.2.10"
			input.setItem(meta)
		}
		input.removeTargets([]string{"192.0.2.0/24", "denied.example.test"})
		var remaining []string
		input.hostMap.Scan(func(k, _ []byte) error {
			var meta contextargs.MetaInput
			if err := meta.Unmarshal(string(k)); err != nil {
				return err
			}
			remaining = append(remaining, meta.Input)
			return nil
		})
		if ignore {
			require.Equal(t, []string{"http://allowed.example.test"}, remaining)
		} else {
			require.Empty(t, remaining)
		}
	}
}
