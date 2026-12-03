package service

import (
	"context"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"ManScan/pkg/protocols/common/contextargs"
	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/scanruntime"
	"ManScan/server/internal/pkg/templateprotocol"
	"ManScan/server/internal/repository"
)

const (
	assetDomainServiceAssetQueueBufferSize   = 4096
	assetDomainServiceAssetQueueBatchSize    = 100
	assetDomainServiceAssetQueueFlushTimeout = time.Second
)

var (
	assetDomainComponentVersionTokenPattern  = regexp.MustCompile(`(?i)^v?\d+(?:[._-]\d+)*(?:\([0-9]+[a-z]?\))?(?:[-+._~]?[0-9a-z]+)*$`)
	assetDomainComponentVersionPrefixPattern = regexp.MustCompile(`(?i)^(v?\d+(?:[._-]\d+)*(?:\([0-9]+[a-z]?\))?(?:[-+._~]?[0-9a-z]+)*),\s*built on\b`)
	assetSSHSoftwareVersionPattern           = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9.+_-]*)[ _/-]([0-9]+(?:[._-][0-9]+)*(?:p[0-9]+)?)$`)
)

type assetDomainServiceAssetResultEvent struct {
	payload         map[string]interface{}
	completedTarget string
}

type assetDomainServiceAssetQueue struct {
	service                     *scanTaskService
	state                       *scanruntime.State
	resolver                    *assetDomainFingerprintTargetResolver
	events                      chan assetDomainServiceAssetResultEvent
	once                        sync.Once
	wg                          sync.WaitGroup
	domainObservations          []repository.AssetDomainObservation
	observations                []repository.AssetDomainServiceAssetObservation
	checkedDomains              []string
	networkRegions              []assetDomainNetworkRegion
	fingerprintStaleSyncEnabled bool
	mu                          sync.Mutex
	resolverMu                  sync.RWMutex
}

func newAssetDomainServiceAssetQueue(service *scanTaskService, states ...*scanruntime.State) *assetDomainServiceAssetQueue {
	var state *scanruntime.State
	if len(states) > 0 {
		state = states[0]
	}
	return newAssetDomainServiceAssetQueueWithResolver(service, state, nil)
}

func newAssetDomainServiceAssetQueueWithResolver(service *scanTaskService, state *scanruntime.State, resolver *assetDomainFingerprintTargetResolver) *assetDomainServiceAssetQueue {
	if service == nil || service.assetDomainRepository == nil {
		return nil
	}

	queue := &assetDomainServiceAssetQueue{
		service:                     service,
		state:                       state,
		resolver:                    resolver,
		events:                      make(chan assetDomainServiceAssetResultEvent, assetDomainServiceAssetQueueBufferSize),
		fingerprintStaleSyncEnabled: true,
	}
	queue.wg.Add(1)
	go queue.runWorker()
	return queue
}

func (q *assetDomainServiceAssetQueue) Enqueue(event assetDomainServiceAssetResultEvent) {
	if q == nil {
		return
	}
	q.events <- event
}

func (q *assetDomainServiceAssetQueue) CloseAndWait() {
	if q == nil {
		return
	}
	q.once.Do(func() {
		close(q.events)
	})
	q.wg.Wait()
}

func (q *assetDomainServiceAssetQueue) SetTargetResolver(resolver *assetDomainFingerprintTargetResolver) {
	if q == nil {
		return
	}
	q.resolverMu.Lock()
	q.resolver = resolver
	q.resolverMu.Unlock()
}

func (q *assetDomainServiceAssetQueue) SetNetworkRegions(regions []assetDomainNetworkRegion) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	q.networkRegions = append([]assetDomainNetworkRegion(nil), regions...)
}

func (q *assetDomainServiceAssetQueue) NetworkRegions() []assetDomainNetworkRegion {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	regions := make([]assetDomainNetworkRegion, 0, len(q.networkRegions))
	regions = append(regions, q.networkRegions...)
	return regions
}

func (q *assetDomainServiceAssetQueue) SetFingerprintStaleSyncEnabled(enabled bool) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	q.fingerprintStaleSyncEnabled = enabled
}

func (q *assetDomainServiceAssetQueue) FingerprintStaleSyncEnabled() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	return q.fingerprintStaleSyncEnabled
}

func (q *assetDomainServiceAssetQueue) Observations() []repository.AssetDomainServiceAssetObservation {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	observations := make([]repository.AssetDomainServiceAssetObservation, 0, len(q.observations))
	observations = append(observations, q.observations...)
	return uniqueAssetDomainServiceAssetObservations(observations)
}

func (q *assetDomainServiceAssetQueue) RecordDomainObservations(observations []repository.AssetDomainObservation) {
	if q == nil || len(observations) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	q.domainObservations = uniqueAssetDomainObservations(append(q.domainObservations, observations...))
}

func (q *assetDomainServiceAssetQueue) DomainObservations() []repository.AssetDomainObservation {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	observations := make([]repository.AssetDomainObservation, 0, len(q.domainObservations))
	observations = append(observations, q.domainObservations...)
	return uniqueAssetDomainObservations(observations)
}

func (q *assetDomainServiceAssetQueue) RecordCheckedDomains(domains []string) {
	if q == nil || len(domains) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	q.checkedDomains = uniqueNonEmptyStrings(append(q.checkedDomains, domains...))
}

func (q *assetDomainServiceAssetQueue) CheckedDomains() []string {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	domains := make([]string, 0, len(q.checkedDomains))
	domains = append(domains, q.checkedDomains...)
	return uniqueNonEmptyStrings(domains)
}

func (q *assetDomainServiceAssetQueue) runWorker() {
	defer q.wg.Done()

	ticker := time.NewTicker(assetDomainServiceAssetQueueFlushTimeout)
	defer ticker.Stop()

	batch := make([]repository.AssetDomainServiceAssetObservation, 0, assetDomainServiceAssetQueueBatchSize)
	var batchObservedAt time.Time
	for {
		select {
		case event, ok := <-q.events:
			if !ok {
				q.flush(batch, batchObservedAt)
				return
			}
			if event.completedTarget != "" {
				flushed := q.flush(batch, batchObservedAt)
				batch = batch[:0]
				batchObservedAt = time.Time{}
				if flushed {
					q.syncCompletedTarget(event.completedTarget)
				}
				continue
			}
			observations := q.build(event)
			if len(observations) > 0 {
				batchObservedAt = time.Now()
			}
			q.record(observations)
			recordAssetDomainFingerprintObservations(q.state, observations)
			batch = append(batch, observations...)
			if len(batch) >= assetDomainServiceAssetQueueBatchSize {
				q.flush(batch, batchObservedAt)
				batch = batch[:0]
				batchObservedAt = time.Time{}
			}
		case <-ticker.C:
			if len(batch) == 0 {
				continue
			}
			q.flush(batch, batchObservedAt)
			batch = batch[:0]
			batchObservedAt = time.Time{}
		}
	}
}

func (q *assetDomainServiceAssetQueue) build(event assetDomainServiceAssetResultEvent) []repository.AssetDomainServiceAssetObservation {
	q.resolverMu.RLock()
	resolver := q.resolver
	q.resolverMu.RUnlock()
	observations, err := q.service.buildAssetDomainServiceAssetsFromPayloadWithResolver(context.Background(), event.payload, resolver)
	if err != nil {
		if q.service.logger != nil {
			q.service.logger.Error("build asset domain service assets from scan result failed", "error", err)
		}
		return nil
	}
	return observations
}

func (q *assetDomainServiceAssetQueue) record(observations []repository.AssetDomainServiceAssetObservation) {
	if q == nil || len(observations) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	q.observations = append(q.observations, observations...)
}

func (q *assetDomainServiceAssetQueue) flush(batch []repository.AssetDomainServiceAssetObservation, observedAt time.Time) bool {
	batch = uniqueAssetDomainServiceAssetObservations(batch)
	if len(batch) == 0 {
		return true
	}

	if err := q.service.syncAssetServiceAssets(context.Background(), batch, nil, q.NetworkRegions(), q.DomainObservations(), observedAt); err != nil {
		if q.service.logger != nil {
			q.service.logger.Error("batch sync asset service assets failed", "count", len(batch), "error", err)
		}
		return false
	}
	return true
}

func (q *assetDomainServiceAssetQueue) syncCompletedTarget(target string) {
	// The existing stale sweep covers both transports. A UDP-only scan cannot
	// invalidate TCP services sharing this endpoint or unrelated UDP templates.
	if contextargs.IsUDPInput(target) || !q.FingerprintStaleSyncEnabled() {
		return
	}
	q.resolverMu.RLock()
	resolver := q.resolver
	q.resolverMu.RUnlock()
	domain := ""
	if resolver != nil {
		domain = resolver.Resolve(map[string]interface{}{"input": target})
	}
	if domain == "" {
		domain = assetDomainFingerprintDomainFromTarget(target)
	}
	if _, ok := assetHostPortEndpointFromAssetEndpoint(domain); !ok {
		if endpoint, _, hasServiceHint := strings.Cut(domain, ","); hasServiceHint {
			if _, valid := assetHostPortEndpointFromAssetEndpoint(endpoint); valid {
				domain = endpoint
			}
		}
	}
	checked := false
	for _, value := range q.CheckedDomains() {
		if value == domain {
			checked = true
			break
		}
	}
	observations := make([]repository.AssetDomainServiceAssetObservation, 0)
	for _, observation := range q.Observations() {
		if observation.Domain == domain {
			observations = append(observations, observation)
		}
	}
	if checked && q.service.assetDomainRepository != nil && len(filterDomainServiceAssetCheckedDomains(context.Background(), []string{domain}, q.DomainObservations())) > 0 {
		if err := q.service.assetDomainRepository.MarkServiceAssetsInactive(context.Background(), observations, []string{domain}, time.Now()); err != nil {
			if q.service.logger != nil {
				q.service.logger.Error("sync completed fingerprint target failed", "domain", domain, "error", err)
			}
			if q.state != nil {
				q.state.Append("warn", "asset_service_asset_target_sync_failed", "指纹识别完成，但同步域名组件存活状态失败")
			}
		}
	}
	endpoint, ok := assetHostPortEndpointFromAssetEndpoint(domain)
	if !ok || endpoint.IsDomain || q.service.assetHostPortRepository == nil {
		return
	}
	domainObservations := q.DomainObservations()
	_, hostPortObservations := splitAssetServiceAssetObservations(context.Background(), observations, q.NetworkRegions(), domainObservations)
	for _, observation := range domainObservations {
		if observation.Domain == domain {
			hostPortObservations = append(hostPortObservations, buildAssetHostPortObservationsFromDomainObservations(context.Background(), []repository.AssetDomainObservation{observation}, q.NetworkRegions())...)
		}
	}
	hostPortObservations = uniqueAssetHostPortObservations(hostPortObservations)
	if err := q.service.assetHostPortRepository.MarkServicesInactive(context.Background(), endpoint.Host, endpoint.PortNumber, hostPortObservations); err != nil {
		if q.service.logger != nil {
			q.service.logger.Error("sync completed host port fingerprint target failed", "target", domain, "error", err)
		}
		if q.state != nil {
			q.state.Append("warn", "asset_host_port_target_sync_failed", "指纹识别完成，但同步主机端口服务存活状态失败")
		}
	}
}

func uniqueAssetDomainObservations(values []repository.AssetDomainObservation) []repository.AssetDomainObservation {
	result := make([]repository.AssetDomainObservation, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value.Domain = strings.TrimSpace(value.Domain)
		if value.Domain == "" {
			continue
		}
		if _, ok := seen[value.Domain]; ok {
			continue
		}
		seen[value.Domain] = struct{}{}
		result = append(result, value)
	}
	return result
}

func (s *scanTaskService) buildAssetDomainServiceAssetsFromPayload(ctx context.Context, payload map[string]interface{}) ([]repository.AssetDomainServiceAssetObservation, error) {
	return s.buildAssetDomainServiceAssetsFromPayloadWithResolver(ctx, payload, nil)
}

func (s *scanTaskService) buildAssetDomainServiceAssetsFromPayloadWithResolver(ctx context.Context, payload map[string]interface{}, resolver *assetDomainFingerprintTargetResolver) ([]repository.AssetDomainServiceAssetObservation, error) {
	if len(payload) == 0 {
		return nil, nil
	}

	templateID := strings.TrimSpace(scanruntime.AsString(payload["template-id"]))
	info := payloadInfo(payload)
	templateDetail, err := s.findTemplateDetail(ctx, templateID)
	if err != nil {
		return nil, err
	}

	payloadTags := interfaceStringSlice(info["tags"])
	templateTags := templateDetailStrings(templateDetail, func(detail *dto.TemplateDetail) []string { return detail.Tags })
	tags := mergeStringSlices(templateTags, payloadTags)
	if !scanruntime.HasFingerprintTag(tags) {
		return nil, nil
	}

	matchedAt := firstNonEmpty(
		scanruntime.AsString(payload["matched-at"]),
		scanruntime.AsString(payload["url"]),
		scanruntime.AsString(payload["host"]),
	)
	domain := vulnerabilityAssetEndpoint(parseVulnerabilityAsset(payload, matchedAt))
	nonHTTPService := assetDomainFingerprintIsNonHTTPService(payload, templateDetail, tags, matchedAt)
	if nonHTTPService {
		// The probe cache describes HTTP endpoints; it must not replace a service's port.
		domain = vulnerabilityAssetEndpoint(parseVulnerabilityAsset(nil, matchedAt))
	} else if resolver != nil {
		if originalDomain := resolver.Resolve(payload); originalDomain != "" {
			domain = originalDomain
		}
	}
	if domain == "" {
		return nil, nil
	}

	componentNames := assetDomainFingerprintComponentNames(payload, templateID, info, tags)
	components := make([]repository.AssetDomainServiceAssetObservation, 0, len(componentNames))
	versionsByName := assetDomainFingerprintExtractedVersions(payload, componentNames, templateDetail)
	for _, componentName := range componentNames {
		components = append(components, repository.AssetDomainServiceAssetObservation{
			Domain:         domain,
			AppName:        componentName,
			AppVersion:     versionsByName[componentName],
			PortProtocol:   assetDomainFingerprintPortProtocol(payload, templateDetail, tags, matchedAt, domain, componentName),
			NonHTTPService: nonHTTPService,
		})
	}
	if software, version, ok := strings.Cut(versionsByName["ssh"], " "); ok && strings.EqualFold(software, "openssh") {
		components = append(components, repository.AssetDomainServiceAssetObservation{
			Domain:         domain,
			AppName:        "openssh",
			AppVersion:     version,
			PortProtocol:   assetDomainFingerprintPortProtocol(payload, templateDetail, tags, matchedAt, domain, "openssh"),
			NonHTTPService: nonHTTPService,
		})
	}
	return uniqueAssetDomainServiceAssetObservations(components), nil
}

func assetDomainFingerprintIsNonHTTPService(payload map[string]interface{}, detail *dto.TemplateDetail, tags []string, matchedAt string) bool {
	endpoint, ok := assetHostPortEndpointFromValue(matchedAt)
	if !ok || endpoint.IsHTTP {
		return false
	}
	protocol := templateprotocol.Normalize(scanruntime.AsString(payload["type"]))
	if protocol == "" && detail != nil && len(detail.Protocols) == 1 {
		protocol = templateprotocol.Normalize(detail.Protocols[0])
	}
	switch protocol {
	case "tcp", "ssl", "javascript", "code":
		return true
	case "":
		for _, tag := range tags {
			switch strings.ToLower(strings.TrimSpace(tag)) {
			case "network", "tcp", "udp", "ssl", "tls":
				return true
			}
		}
	}
	return false
}

func assetDomainFingerprintPortProtocol(payload map[string]interface{}, templateDetail *dto.TemplateDetail, tags []string, matchedAt, domain, componentName string) string {
	for _, values := range []map[string]interface{}{
		payload,
		payloadInfo(payload),
		interfaceMap(payload["metadata"]),
		interfaceMap(payloadInfo(payload)["metadata"]),
	} {
		for _, key := range []string{"port_protocol", "port-protocol", "transport", "network", "proto", "protocol"} {
			if protocol := normalizeAssetHostPortProtocol(scanruntime.AsString(values[key])); protocol != "" {
				return protocol
			}
		}
	}

	if protocol := assetDomainFingerprintResponsePortProtocol(payload); protocol != "" {
		return protocol
	}

	for _, value := range []string{
		scanruntime.AsString(payload["type"]),
		scanruntime.AsString(payload["scheme"]),
	} {
		if protocol := assetHostPortProtocolFromTemplateProtocol(value); protocol != "" {
			return protocol
		}
	}
	if templateDetail != nil {
		for _, value := range templateDetail.Protocols {
			if protocol := assetHostPortProtocolFromTemplateProtocol(value); protocol != "" {
				return protocol
			}
		}
	}
	for _, value := range []string{matchedAt, scanruntime.AsString(payload["url"]), scanruntime.AsString(payload["host"]), domain} {
		if parsed, ok := parseEndpoint(value); ok {
			if protocol := assetHostPortProtocolFromScheme(parsed.Scheme); protocol != "" {
				return protocol
			}
		}
	}
	protocol := ""
	for _, tag := range tags {
		candidate := normalizeAssetHostPortProtocol(tag)
		if candidate == "" {
			continue
		}
		if protocol != "" && protocol != candidate {
			return ""
		}
		protocol = candidate
	}
	if protocol != "" {
		return protocol
	}
	return assetHostPortProtocolFromServiceName(componentName)
}

// SIP probes export the successful transport for every detected product. Static
// tcp/udp tags describe all candidates and cannot identify the matched transport.
func assetDomainFingerprintResponsePortProtocol(payload map[string]interface{}) string {
	if strings.TrimSpace(scanruntime.AsString(payload["template-id"])) != "sip-options-detect" {
		return ""
	}
	response, ok := normalizeDetailValue(payload["response"])
	if !ok {
		return ""
	}
	values := interfaceMap(response)
	if scanruntime.AsString(values["service"]) != "sip" {
		return ""
	}
	return normalizeAssetHostPortProtocol(scanruntime.AsString(values["transport"]))
}

func assetHostPortProtocolFromTemplateProtocol(value string) string {
	switch templateprotocol.Normalize(value) {
	case "http", "tcp", "ssl", "headless", "websocket":
		return "tcp"
	default:
		return normalizeAssetHostPortProtocol(value)
	}
}

func assetHostPortProtocolFromScheme(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "http", "https", "ws", "wss", "tcp", "tls", "ssl":
		return "tcp"
	case "udp":
		return "udp"
	default:
		return ""
	}
}

type assetDomainFingerprintTargetResolver struct {
	endpointToDomain map[string]string
	hostToDomain     map[string]string
}

func newAssetDomainFingerprintTargetResolver(targets []assetDomainFingerprintTarget) *assetDomainFingerprintTargetResolver {
	resolver := &assetDomainFingerprintTargetResolver{
		endpointToDomain: make(map[string]string),
		hostToDomain:     make(map[string]string),
	}
	for _, target := range targets {
		domain := strings.TrimSpace(target.Domain)
		if domain == "" {
			continue
		}
		resolver.add(target.Input, domain)
		resolver.add(target.FinalURL, domain)
		resolver.add(target.Domain, domain)
	}
	return resolver
}

func (r *assetDomainFingerprintTargetResolver) add(value, domain string) {
	endpoint, host := assetDomainFingerprintValueKeys(value)
	if endpoint != "" {
		addUniqueAssetDomainFingerprintAlias(r.endpointToDomain, endpoint, domain)
	}
	if host != "" {
		addUniqueAssetDomainFingerprintAlias(r.hostToDomain, host, domain)
	}
}

func (r *assetDomainFingerprintTargetResolver) Resolve(payload map[string]interface{}) string {
	if r == nil {
		return ""
	}
	for _, key := range []string{"input", "matched-at", "url", "host"} {
		endpoint, host := assetDomainFingerprintValueKeys(scanruntime.AsString(payload[key]))
		if endpoint != "" {
			if domain := r.endpointToDomain[endpoint]; domain != "" {
				return domain
			}
		}
		if host != "" {
			if domain := r.hostToDomain[host]; domain != "" {
				return domain
			}
		}
	}
	return ""
}

func assetDomainFingerprintValueKeys(value string) (string, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", ""
	}
	parsed, ok := parseEndpoint(value)
	if !ok {
		value = strings.ToLower(value)
		return value, value
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if host == "" {
		return "", ""
	}
	port := strings.TrimSpace(parsed.Port())
	if port == "" {
		switch strings.ToLower(parsed.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	if port == "" {
		return host, host
	}
	return net.JoinHostPort(host, port), host
}

func addUniqueAssetDomainFingerprintAlias(aliases map[string]string, key, domain string) {
	if key == "" {
		return
	}
	if current, ok := aliases[key]; ok && current != domain {
		aliases[key] = ""
		return
	}
	aliases[key] = domain
}

func assetDomainFingerprintComponentNames(payload map[string]interface{}, templateID string, info map[string]interface{}, tags []string) []string {
	names := make([]string, 0)
	if name := normalizeAssetDomainComponentName(scanruntime.AsString(payload["matcher-name"])); name != "" {
		names = append(names, name)
	}

	templateID = strings.ToLower(strings.TrimSpace(templateID))
	infoName := strings.ToLower(strings.TrimSpace(scanruntime.AsString(info["name"])))
	for _, tag := range tags {
		tag = normalizeAssetDomainComponentName(tag)
		if tag == "" || scanruntime.HasFingerprintTag([]string{tag}) {
			continue
		}
		if !strings.Contains(templateID, tag) && !strings.Contains(infoName, tag) {
			continue
		}
		names = append(names, tag)
	}

	for _, extracted := range interfaceStringSlice(payload["extracted-results"]) {
		appName, _ := splitAssetDomainComponentVersion(extracted)
		appName = normalizeAssetDomainComponentName(appName)
		if isAssetDomainVersionFieldName(appName) {
			continue
		}
		if appName != "" && appName != normalizeAssetDomainComponentName(extracted) {
			names = append(names, appName)
		}
	}
	return uniqueComponentNames(names)
}

// assetDomainFingerprintVersionProduct only resolves an existing component by
// exact product name. Template metadata must not create components or infer aliases.
func assetDomainFingerprintVersionProduct(payload map[string]interface{}, templateDetail *dto.TemplateDetail, componentNames []string) string {
	metadata := interfaceMap(payloadInfo(payload)["metadata"])
	value, present := metadata["product"]
	product := ""
	if present {
		var ok bool
		product, ok = value.(string)
		if !ok {
			return ""
		}
	}
	if strings.TrimSpace(product) == "" && templateDetail != nil {
		product = templateDetail.Product
	}
	product = normalizeAssetDomainComponentName(product)
	if product == "" || strings.ContainsAny(product, ",;\r\n") {
		return ""
	}
	for _, component := range componentNames {
		if component == product {
			return component
		}
	}
	return ""
}

func assetDomainFingerprintExtractedVersions(payload map[string]interface{}, componentNames []string, templateDetail *dto.TemplateDetail) map[string]string {
	versions := make(map[string]string)
	extractedResults := interfaceStringSlice(payload["extracted-results"])
	if len(extractedResults) == 0 {
		return versions
	}
	if strings.TrimSpace(scanruntime.AsString(payload["template-id"])) == "ssh-server-enumeration" && len(componentNames) == 1 && componentNames[0] == "ssh" {
		for _, extracted := range extractedResults {
			if version := normalizeAssetSSHSoftwareVersion(extracted); version != "" {
				versions["ssh"] = version
				return versions
			}
		}
	}

	componentSet := make(map[string]struct{}, len(componentNames))
	for _, name := range componentNames {
		componentSet[name] = struct{}{}
	}
	fallbackComponent := assetDomainFingerprintVersionProduct(payload, templateDetail, componentNames)
	if len(componentNames) == 1 {
		fallbackComponent = componentNames[0]
	}
	fallbackVersion := ""
	conflictingVersions := false
	for _, extracted := range extractedResults {
		appName, appVersion := splitAssetDomainComponentVersion(extracted)
		appName = normalizeAssetDomainComponentName(appName)
		appVersion = normalizeAssetDomainComponentVersion(appVersion)
		genericVersionField := isAssetDomainVersionFieldName(appName)
		if !genericVersionField && appName != "" && appVersion != "" {
			if _, ok := componentSet[appName]; ok {
				versions[appName] = appVersion
			}
			continue
		}
		if !genericVersionField {
			appVersion = normalizeAssetDomainComponentVersion(extracted)
		}
		if fallbackComponent != "" && appVersion != "" {
			if fallbackVersion != "" && fallbackVersion != appVersion {
				conflictingVersions = true
			}
			fallbackVersion = appVersion
		}
	}
	// Explicit component versions always win, regardless of extraction order.
	// Product identifies a component, but cannot choose between conflicting values.
	if fallbackComponent != "" && fallbackVersion != "" && versions[fallbackComponent] == "" &&
		(len(componentNames) == 1 || !conflictingVersions) {
		versions[fallbackComponent] = fallbackVersion
	}
	return versions
}

func isAssetDomainVersionFieldName(value string) bool {
	switch strings.Trim(strings.ToLower(strings.TrimSpace(value)), `"'`) {
	case "version", "versions", "app_version", "app-version", "appversion", "version_info", "version-info", "versioninfo":
		return true
	default:
		return false
	}
}

func normalizeAssetDomainComponentVersion(value string) string {
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	if value == "" {
		return ""
	}
	if assetDomainComponentVersionTokenPattern.MatchString(value) {
		return value
	}
	// Fingerprint extractors may append build metadata, for example
	// "3.4.14-4c25d..., built on ...". Keep the version token before it.
	if matches := assetDomainComponentVersionPrefixPattern.FindStringSubmatch(value); len(matches) == 2 {
		return matches[1]
	}
	for _, separator := range []string{"/", " "} {
		if index := strings.LastIndex(value, separator); index >= 0 && index+1 < len(value) {
			candidate := strings.Trim(strings.TrimSpace(value[index+1:]), `"'`)
			if assetDomainComponentVersionTokenPattern.MatchString(candidate) {
				return candidate
			}
		}
	}
	return ""
}

func normalizeAssetSSHSoftwareVersion(value string) string {
	matches := assetSSHSoftwareVersionPattern.FindStringSubmatch(strings.TrimSpace(value))
	if len(matches) != 3 {
		return ""
	}
	return matches[1] + " " + matches[2]
}

func uniqueComponentNames(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = normalizeAssetDomainComponentName(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}
