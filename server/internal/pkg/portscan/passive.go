package portscan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"ManScan/pkg/input/provider/list"
	"ManScan/server/internal/model/dto"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
	"golang.org/x/time/rate"
)

// passive uses the same fixed InternetDB source as naabu, with cancellable requests
// and explicit failures; upstream's passive loop does not attach the task context.
func (s *sdkScanner) passive(ctx context.Context, c dto.PortScanConfig, ips, exclusions []string, emit func(Finding) error) (Report, error) {
	report := Report{Targets: len(ips)}
	opts := runner.Options{Ports: portsFor(c)}
	ports, err := runner.ParsePorts(&opts)
	if err != nil {
		return report, err
	}
	selected := map[int]bool{}
	for _, p := range ports {
		selected[p.Port] = true
	}
	matcher := list.NewExclusionMatcher(exclusions)
	client := s.passiveClient
	if client == nil {
		client = &http.Client{Timeout: time.Duration(*c.TimeoutMS) * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	defer client.CloseIdleConnections()
	limiter := rate.NewLimiter(rate.Limit(*c.Rate), 1)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	fail := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
	}
	for i := 0; i < min(*c.Concurrency, len(ips)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if err := limiter.Wait(ctx); err != nil {
					return
				}
				addr, err := netip.ParseAddr(ip)
				if err != nil {
					fail(err)
					return
				}
				// InternetDB has no private/link-local inventory; never submit those addresses.
				if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
					continue
				}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://internetdb.shodan.io/"+addr.String(), nil)
				if err != nil {
					fail(err)
					return
				}
				resp, err := client.Do(req)
				if err != nil {
					fail(fmt.Errorf("Shodan 查询失败: %w", err))
					return
				}
				if resp.StatusCode == http.StatusNotFound {
					err = resp.Body.Close()
					if err != nil {
						fail(err)
						return
					}
					continue
				}
				if resp.StatusCode != http.StatusOK {
					closeErr := resp.Body.Close()
					fail(fmt.Errorf("Shodan 查询返回 HTTP %d (close: %v)", resp.StatusCode, closeErr))
					return
				}
				var body struct {
					Ports []int `json:"ports"`
				}
				err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
				closeErr := resp.Body.Close()
				if err != nil {
					fail(err)
					return
				}
				if closeErr != nil {
					fail(closeErr)
					return
				}
				mu.Lock()
				for _, p := range body.Ports {
					if !selected[p] {
						continue
					}
					if _, deny := matcher.Match(net.JoinHostPort(ip, strconv.Itoa(p))); deny {
						continue
					}
					if err := emit(Finding{IP: ip, Port: p, Protocol: "tcp", Passive: true}); err != nil {
						if firstErr == nil {
							firstErr = err
						}
						cancel()
						break
					}
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, ip := range ips {
		select {
		case jobs <- ip:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		return report, firstErr
	}
	return report, ctx.Err()
}
