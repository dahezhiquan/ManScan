package service

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// expandIPv4LastOctetRange expands a bare IPv4 range such as 192.0.2.161-190.
// A nil slice leaves other target formats (including URLs and domains) unchanged.
func expandIPv4LastOctetRange(value string) ([]string, error) {
	start, end, found := strings.Cut(value, "-")
	if !found || strings.Count(start, ".") != 3 || strings.Trim(start, "0123456789.") != "" ||
		end == "" || strings.Trim(end, "0123456789") != "" {
		return nil, nil
	}
	address, err := netip.ParseAddr(start)
	if err != nil || !address.Is4() {
		return nil, fmt.Errorf("无效的 IPv4 范围 %q：起始地址不合法", value)
	}
	octets := address.As4()
	last, err := strconv.Atoi(end)
	if err != nil || last > 255 || last < int(octets[3]) {
		return nil, fmt.Errorf("无效的 IPv4 范围 %q：结束末段须在 %d 到 255 之间", value, octets[3])
	}
	ips := make([]string, 0, last-int(octets[3])+1)
	for current := int(octets[3]); current <= last; current++ {
		octets[3] = byte(current)
		ips = append(ips, netip.AddrFrom4(octets).String())
	}
	return ips, nil
}
