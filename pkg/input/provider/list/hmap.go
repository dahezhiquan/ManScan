// package list implements a hybrid hmap/filekv backed input provider
// for nuclei that can either stream or store results using different kv stores.
package list

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"

	providerTypes "ManScan/pkg/input/types"
	"ManScan/pkg/protocols/common/contextargs"
	"ManScan/pkg/protocols/common/protocolstate"
	"ManScan/pkg/protocols/common/uncover"
	"ManScan/pkg/types"
	"ManScan/pkg/utils/expand"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/hmap/filekv"
	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/mapcidr/asn"
	uncoverlib "github.com/projectdiscovery/uncover"
	fileutil "github.com/projectdiscovery/utils/file"
	iputil "github.com/projectdiscovery/utils/ip"
	readerutil "github.com/projectdiscovery/utils/reader"
	sliceutil "github.com/projectdiscovery/utils/slice"
	urlutil "github.com/projectdiscovery/utils/url"
)

const DefaultMaxDedupeItemsCount = 10000

type excludedInput struct {
	key    string
	target string
	rule   string
}

// ListInputProvider is a hmap/filekv backed nuclei ListInputProvider provider
// it supports list type of input ex: urls,file,stdin,uncover,etc. (i.e just url not complete request/response)
type ListInputProvider struct {
	ignoreResolvedIPExclusions bool
	ipOptions                  *ipOptions
	inputCount                 int64
	excludedCount              int64
	dupeCount                  int64
	skippedCount               int64
	hostMap                    *hybrid.HybridMap
	excludedHosts              map[string]string
	hostMapStream              *filekv.FileDB
	hostMapStreamOnce          sync.Once
	sync.Once
}

// Options is a wrapper around types.Options structure
type Options struct {
	// Options contains options for hmap provider
	Options *types.Options
	// NotFoundCallback is called for each not found target
	// This overrides error handling for not found target
	NotFoundCallback func(template string) bool
}

// New creates a new hmap backed nuclei Input Provider
// and initializes it based on the passed options Model.
func New(opts *Options) (*ListInputProvider, error) {
	options := opts.Options

	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	if err != nil {
		return nil, errors.Wrap(err, "could not create temporary input file")
	}

	input := &ListInputProvider{
		hostMap:                    hm,
		ignoreResolvedIPExclusions: options.IgnoreResolvedIPExclusions,
		ipOptions: &ipOptions{
			ScanAllIPs: options.ScanAllIPs,
			IPV4:       sliceutil.Contains(options.IPVersion, "4"),
			IPV6:       sliceutil.Contains(options.IPVersion, "6"),
		},
		excludedHosts: make(map[string]string),
	}
	if options.Stream {
		fkvOptions := filekv.DefaultOptions
		fkvOptions.MaxItems = DefaultMaxDedupeItemsCount
		if tmpFileName, err := fileutil.GetTempFileName(); err != nil {
			return nil, errors.Wrap(err, "could not create temporary input file")
		} else {
			fkvOptions.Path = tmpFileName
		}
		fkv, err := filekv.Open(fkvOptions)
		if err != nil {
			return nil, errors.Wrap(err, "could not create temporary unsorted input file")
		}
		input.hostMapStream = fkv
	}
	if initErr := input.initializeInputSources(opts); initErr != nil {
		return nil, initErr
	}
	if input.excludedCount > 0 {
		gologger.Info().Msgf("Number of hosts excluded from input: %d", input.excludedCount)
	}
	if input.dupeCount > 0 {
		gologger.Info().Msgf("Supplied input was automatically deduplicated (%d removed).", input.dupeCount)
	}
	if input.skippedCount > 0 {
		gologger.Info().Msgf("Number of hosts skipped from input due to exclusion: %d", input.skippedCount)
	}
	return input, nil
}

// Count returns the input count
func (i *ListInputProvider) Count() int64 {
	return i.inputCount
}

// Iterate over all inputs in order
func (i *ListInputProvider) Iterate(callback func(value *contextargs.MetaInput) bool) {
	if i.hostMapStream != nil {
		i.hostMapStreamOnce.Do(func() {
			if err := i.hostMapStream.Process(); err != nil {
				gologger.Warning().Msgf("error in stream mode processing: %s\n", err)
			}
		})
	}
	callbackFunc := func(k, _ []byte) error {
		metaInput := contextargs.NewMetaInput()
		if err := metaInput.Unmarshal(string(k)); err != nil {
			return err
		}
		if !callback(metaInput) {
			return io.EOF
		}
		return nil
	}
	if i.hostMapStream != nil {
		_ = i.hostMapStream.Scan(callbackFunc)
	} else {
		i.hostMap.Scan(callbackFunc)
	}
}

// Set normalizes and stores passed input values
func (i *ListInputProvider) Set(executionId string, value string) {
	URL := strings.TrimSpace(value)
	if URL == "" {
		return
	}
	// parse hostname if url is given
	urlx, err := urlutil.Parse(contextargs.NetworkInput(URL))
	if err != nil || (urlx != nil && urlx.Host == "") {
		gologger.Debug().Label("url").MsgFunc(func() string {
			if err != nil {
				return fmt.Sprintf("failed to parse url %v got %v skipping ip selection", URL, err)
			}
			return fmt.Sprintf("got empty hostname for %v skipping ip selection", URL)
		})
		metaInput := contextargs.NewMetaInput()
		metaInput.Input = URL
		i.setItem(metaInput)
		return
	}

	// Check if input is ip or hostname
	if iputil.IsIP(urlx.Hostname()) {
		metaInput := contextargs.NewMetaInput()
		metaInput.Input = URL
		i.setItem(metaInput)
		return
	}

	if i.ipOptions.ScanAllIPs {
		// scan all ips
		dialers := protocolstate.GetDialersWithId(executionId)
		if dialers == nil {
			panic("dialers with executionId " + executionId + " not found")
		}

		dnsData, err := dialers.Fastdialer.GetDNSData(urlx.Hostname())
		if err == nil {
			if (len(dnsData.A) + len(dnsData.AAAA)) > 0 {
				var ips []string
				if i.ipOptions.IPV4 {
					ips = append(ips, dnsData.A...)
				}
				if i.ipOptions.IPV6 {
					ips = append(ips, dnsData.AAAA...)
				}
				for _, ip := range ips {
					if ip == "" {
						continue
					}
					metaInput := contextargs.NewMetaInput()
					metaInput.Input = URL
					metaInput.CustomIP = ip
					i.setItem(metaInput)
				}
				return
			} else {
				gologger.Debug().Msgf("scanAllIps: no ip's found reverting to default")
			}
		} else {
			// failed to scanallips falling back to defaults
			gologger.Debug().Msgf("scanAllIps: dns resolution failed: %v", err)
		}
	}

	ips := []string{}
	// only scan the target but ipv6 if it has one
	if i.ipOptions.IPV6 {
		dialers := protocolstate.GetDialersWithId(executionId)
		if dialers == nil {
			panic("dialers with executionId " + executionId + " not found")
		}

		dnsData, err := dialers.Fastdialer.GetDNSData(urlx.Hostname())
		if err == nil && len(dnsData.AAAA) > 0 {
			// pick/ prefer 1st
			ips = append(ips, dnsData.AAAA[0])
		} else {
			gologger.Warning().Msgf("target does not have ipv6 address falling back to ipv4 %v\n", err)
		}
	}
	if i.ipOptions.IPV4 {
		// if IPV4 is enabled do not specify ip let dialer handle it
		ips = append(ips, "")
	}

	for _, ip := range ips {
		metaInput := contextargs.NewMetaInput()
		if ip != "" {
			metaInput.Input = URL
			metaInput.CustomIP = ip
			i.setItem(metaInput)
		} else {
			metaInput.Input = URL
			i.setItem(metaInput)
		}
	}
}

// SetWithProbe only sets the input if it is live
func (i *ListInputProvider) SetWithProbe(executionId string, value string, probe providerTypes.InputLivenessProbe) error {
	probedValue, err := probe.ProbeURL(value)
	if err != nil {
		return err
	}
	i.Set(executionId, probedValue)
	return nil
}

// SetWithExclusions normalizes and stores passed input values if not excluded
func (i *ListInputProvider) SetWithExclusions(executionId string, value string) error {
	URL := strings.TrimSpace(value)
	if URL == "" {
		return nil
	}
	if rule, excluded := i.excludedRule(URL); excluded {
		i.skippedCount++
		logExcludedTarget(URL, rule)
		return nil
	}
	i.Set(executionId, URL)
	return nil
}

// ListInputProvider is a hmap/filekv backed nuclei ListInputProvider provider
func (i *ListInputProvider) InputType() string {
	return "ListInputProvider"
}

// Close closes the input provider
func (i *ListInputProvider) Close() {
	_ = i.hostMap.Close()
	if i.hostMapStream != nil {
		i.hostMapStream.Close()
	}
}

// initializeInputSources initializes the input sources for hmap input
func (i *ListInputProvider) initializeInputSources(opts *Options) error {
	options := opts.Options

	// Handle targets flags
	for _, target := range options.Targets {
		switch {
		case iputil.IsCIDR(target):
			ips := expand.CIDR(target)
			i.addTargets(options.ExecutionId, ips)
		case asn.IsASN(target):
			ips := expand.ASN(target)
			i.addTargets(options.ExecutionId, ips)
		default:
			i.Set(options.ExecutionId, target)
		}
	}

	// Handle stdin
	if options.Stdin {
		i.scanInputFromReader(
			options.ExecutionId,
			readerutil.TimeoutReader{Reader: os.Stdin, Timeout: time.Duration(options.InputReadTimeout)})
	}

	// Handle target file
	if options.TargetsFilePath != "" {
		input, inputErr := os.Open(options.TargetsFilePath)
		if inputErr != nil {
			// Handle cloud based input here.
			if opts.NotFoundCallback == nil || !opts.NotFoundCallback(options.TargetsFilePath) {
				return errors.Wrap(inputErr, "could not open targets file")
			}
		}
		if input != nil {
			i.scanInputFromReader(options.ExecutionId, input)
			_ = input.Close()
		}
	}
	if options.Uncover && options.UncoverQuery != nil {
		gologger.Info().Msgf("Running uncover query against: %s", strings.Join(options.UncoverEngine, ","))
		uncoverOpts := &uncoverlib.Options{
			Agents:        options.UncoverEngine,
			Queries:       options.UncoverQuery,
			Limit:         options.UncoverLimit,
			MaxRetry:      options.Retries,
			Timeout:       options.Timeout,
			RateLimit:     uint(options.UncoverRateLimit),
			RateLimitUnit: time.Minute, // default unit is minute
		}
		ch, err := uncover.GetTargetsFromUncover(context.TODO(), options.UncoverField, uncoverOpts)
		if err != nil {
			return err
		}
		for c := range ch {
			i.Set(options.ExecutionId, c)
		}
	}

	if len(options.ExcludeTargets) > 0 {
		for _, target := range options.ExcludeTargets {
			switch {
			case iputil.IsCIDR(target):
				i.removeTargets([]string{target})
			case asn.IsASN(target):
				cidrs, _ := asn.GetCIDRsForASNNum(target)
				cidrStrs := make([]string, 0, len(cidrs))
				for _, cidr := range cidrs {
					cidrStrs = append(cidrStrs, cidr.String())
				}
				i.removeTargets(cidrStrs)
			default:
				i.Del(options.ExecutionId, target)
			}
		}
	}

	return nil
}

// scanInputFromReader scans a line of input from reader and passes it for storage
func (i *ListInputProvider) scanInputFromReader(executionId string, reader io.Reader) {
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		item := scanner.Text()
		switch {
		case iputil.IsCIDR(item):
			ips := expand.CIDR(item)
			i.addTargets(executionId, ips)
		case asn.IsASN(item):
			ips := expand.ASN(item)
			i.addTargets(executionId, ips)
		default:
			i.Set(executionId, item)
		}
	}
}

// excludedRule returns the rule that previously removed the input.
func (i *ListInputProvider) excludedRule(URL string) (string, bool) {
	metaInput := contextargs.NewMetaInput()
	metaInput.Input = URL
	key, err := metaInput.MarshalString()
	if err != nil {
		gologger.Warning().Msgf("%s\n", err)
		return "", false
	}

	rule, exists := i.excludedHosts[key]
	return rule, exists
}

func logExcludedTarget(target, rule string) {
	gologger.Info().Msgf("[禁扫跳过] 目标 %q 命中规则 %q", target, rule)
}

func (i *ListInputProvider) Del(executionId string, value string) {
	URL := strings.TrimSpace(value)
	if URL == "" {
		return
	}
	// parse hostname if url is given
	urlx, err := urlutil.Parse(contextargs.NetworkInput(URL))
	if err != nil || (urlx != nil && urlx.Host == "") {
		gologger.Debug().Label("url").MsgFunc(func() string {
			if err != nil {
				return fmt.Sprintf("failed to parse url %v got %v skipping ip selection", URL, err)
			}
			return fmt.Sprintf("got empty hostname for %v skipping ip selection", URL)
		})
		metaInput := contextargs.NewMetaInput()
		metaInput.Input = URL
		i.delItem(metaInput)
		return
	}

	// Check if input is ip or hostname
	if iputil.IsIP(urlx.Hostname()) {
		metaInput := contextargs.NewMetaInput()
		metaInput.Input = URL
		i.delItem(metaInput)
		return
	}

	if i.ipOptions.ScanAllIPs {
		// scan all ips
		dialers := protocolstate.GetDialersWithId(executionId)
		if dialers == nil {
			panic("dialers with executionId " + executionId + " not found")
		}

		dnsData, err := dialers.Fastdialer.GetDNSData(urlx.Hostname())
		if err == nil {
			if (len(dnsData.A) + len(dnsData.AAAA)) > 0 {
				var ips []string
				if i.ipOptions.IPV4 {
					ips = append(ips, dnsData.A...)
				}
				if i.ipOptions.IPV6 {
					ips = append(ips, dnsData.AAAA...)
				}
				for _, ip := range ips {
					if ip == "" {
						continue
					}
					metaInput := contextargs.NewMetaInput()
					metaInput.Input = value
					metaInput.CustomIP = ip
					i.delItem(metaInput)
				}
				return
			} else {
				gologger.Debug().Msgf("scanAllIps: no ip's found reverting to default")
			}
		} else {
			// failed to scanallips falling back to defaults
			gologger.Debug().Msgf("scanAllIps: dns resolution failed: %v", err)
		}
	}

	ips := []string{}
	// only scan the target but ipv6 if it has one
	if i.ipOptions.IPV6 {
		dialers := protocolstate.GetDialersWithId(executionId)
		if dialers == nil {
			panic("dialers with executionId " + executionId + " not found")
		}

		dnsData, err := dialers.Fastdialer.GetDNSData(urlx.Hostname())
		if err == nil && len(dnsData.AAAA) > 0 {
			// pick/ prefer 1st
			ips = append(ips, dnsData.AAAA[0])
		} else {
			gologger.Warning().Msgf("target does not have ipv6 address falling back to ipv4 %v\n", err)
		}
	}
	if i.ipOptions.IPV4 {
		// if IPV4 is enabled do not specify ip let dialer handle it
		ips = append(ips, "")
	}

	for _, ip := range ips {
		metaInput := contextargs.NewMetaInput()
		if ip != "" {
			metaInput.Input = URL
			metaInput.CustomIP = ip
			i.delItem(metaInput)
		} else {
			metaInput.Input = URL
			i.delItem(metaInput)
		}
	}
}

// setItem in the kv store
func (i *ListInputProvider) setItem(metaInput *contextargs.MetaInput) {
	key, err := metaInput.MarshalString()
	if err != nil {
		gologger.Warning().Msgf("%s\n", err)
		return
	}
	if _, ok := i.hostMap.Get(key); ok {
		i.dupeCount++
		return
	}

	i.inputCount++ // tracks target count
	_ = i.hostMap.Set(key, nil)
	if i.hostMapStream != nil {
		i.setHostMapStream(key)
	}
}

const removeTargetsChunkSize = 5000

// delItem removes all hostMap entries matching any of the given targets in a single scan.
func (i *ListInputProvider) delItem(targets ...*contextargs.MetaInput) {
	var parsed []exclusionRule
	for _, mi := range targets {
		if rule, ok := parseHostExclusion(mi.Input); ok {
			parsed = append(parsed, rule)
		}
	}
	if len(parsed) == 0 {
		return
	}

	var keysToDelete []excludedInput
	i.hostMap.Scan(func(k, _ []byte) error {
		var tmpMetaInput contextargs.MetaInput
		if err := tmpMetaInput.Unmarshal(string(k)); err != nil {
			return nil
		}
		tmpKey, err := tmpMetaInput.MarshalString()
		if err != nil {
			return nil
		}
		tmpUrl, err := urlutil.ParseURL(contextargs.NetworkInput(tmpMetaInput.Input), true)
		if err != nil {
			return nil
		}
		for _, pt := range parsed {
			if pt.matches(tmpUrl.Hostname(), tmpUrl.Port(), tmpUrl.Host, i.exclusionIP(tmpMetaInput.CustomIP)) {
				keysToDelete = append(keysToDelete, excludedInput{key: tmpKey, target: tmpMetaInput.Input, rule: pt.raw})
				break
			}
		}
		return nil
	})

	for _, item := range keysToDelete {
		_ = i.hostMap.Del(item.key)
		i.excludedHosts[item.key] = item.rule
		i.excludedCount++
		i.inputCount--
		logExcludedTarget(item.target, item.rule)
	}
}

// setHostMapStream sets item in stream mode
func (i *ListInputProvider) setHostMapStream(data string) {
	if _, err := i.hostMapStream.Merge([][]byte{[]byte(data)}); err != nil {
		gologger.Warning().Msgf("%s\n", err)
		return
	}
}

func (i *ListInputProvider) addTargets(executionId string, targets []string) {
	for _, target := range targets {
		i.Set(executionId, target)
	}
}

func (i *ListInputProvider) removeTargets(targets []string) {
	var cidrs []*net.IPNet
	var otherTargets []string

	for _, t := range targets {
		if _, ipnet, err := net.ParseCIDR(t); err == nil {
			cidrs = append(cidrs, ipnet)
		} else {
			otherTargets = append(otherTargets, t)
		}
	}

	// CIDR targets: single scan with containment check
	if len(cidrs) > 0 {
		var keysToDelete []excludedInput
		i.hostMap.Scan(func(k, _ []byte) error {
			var mi contextargs.MetaInput
			if err := mi.Unmarshal(string(k)); err != nil {
				return nil
			}
			key, err := mi.MarshalString()
			if err != nil {
				return nil
			}
			parsed, err := urlutil.ParseURL(contextargs.NetworkInput(mi.Input), true)
			if err != nil {
				return nil
			}
			for _, cidr := range cidrs {
				if (exclusionRule{network: cidr}).matches(parsed.Hostname(), parsed.Port(), parsed.Host, i.exclusionIP(mi.CustomIP)) {
					keysToDelete = append(keysToDelete, excludedInput{key: key, target: mi.Input, rule: cidr.String()})
					break
				}
			}
			return nil
		})
		for _, item := range keysToDelete {
			_ = i.hostMap.Del(item.key)
			i.excludedHosts[item.key] = item.rule
			i.excludedCount++
			i.inputCount--
			logExcludedTarget(item.target, item.rule)
		}
	}

	// other targets: chunked delItem with existing hostname+regex matching
	for start := 0; start < len(otherTargets); start += removeTargetsChunkSize {
		end := start + removeTargetsChunkSize
		if end > len(otherTargets) {
			end = len(otherTargets)
		}
		chunk := otherTargets[start:end]
		metaInputs := make([]*contextargs.MetaInput, 0, len(chunk))
		for _, target := range chunk {
			mi := contextargs.NewMetaInput()
			mi.Input = target
			metaInputs = append(metaInputs, mi)
		}
		i.delItem(metaInputs...)
	}
}

// exclusionIP omits derived addresses when exclusions apply only to literal targets.
func (i *ListInputProvider) exclusionIP(ip string) string {
	if i.ignoreResolvedIPExclusions {
		return ""
	}
	return ip
}
