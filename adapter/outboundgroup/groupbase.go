package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/sync/semaphore"
)

type GroupBase struct {
	*outbound.Base
	hidden            bool
	icon              string
	filterRegs        []*regexp2.Regexp
	excludeFilterRegs []*regexp2.Regexp
	excludeTypeArray  []string
	providers         []P.ProxyProvider
	failedTestMux     sync.Mutex
	failedTimes       int
	failedTime        time.Time
	failedTesting     atomic.Bool
	testTimeout       int
	maxFailedTimes    int
	emptyFallback     C.Proxy

	// for GetProxies
	getProxiesMutex  sync.Mutex
	providerVersions []uint32
	providerProxies  []C.Proxy
}

type GroupBaseOption struct {
	Name           string
	Type           C.AdapterType
	Hidden         bool
	Icon           string
	Filter         string
	ExcludeFilter  string
	ExcludeType    string
	TestTimeout    int
	MaxFailedTimes int
	EmptyFallback  C.Proxy
	Providers      []P.ProxyProvider
}

type groupFilters struct {
	include, exclude []*regexp2.Regexp
}

func compileGroupFilter(field, value string) ([]*regexp2.Regexp, error) {
	if value == "" {
		return nil, nil
	}
	var regs []*regexp2.Regexp
	for pattern := range strings.SplitSeq(value, "`") {
		re, err := regexp2.Compile(pattern, regexp2.None)
		if err != nil {
			return nil, fmt.Errorf("invalid %s expression %d", field, len(regs)+1)
		}
		regs = append(regs, re)
	}
	return regs, nil
}

func compileGroupFilters(filter, exclude string) (*groupFilters, error) {
	includeRegs, err := compileGroupFilter("filter", filter)
	if err != nil {
		return nil, err
	}
	excludeRegs, err := compileGroupFilter("exclude-filter", exclude)
	if err != nil {
		return nil, err
	}
	return &groupFilters{include: includeRegs, exclude: excludeRegs}, nil
}

func (o GroupCommonOption) newBase(kind C.AdapterType, fallback C.Proxy, providers []P.ProxyProvider) (*GroupBase, error) {
	return newGroupBase(GroupBaseOption{
		Name:           o.Name,
		Type:           kind,
		Hidden:         o.Hidden,
		Icon:           o.Icon,
		Filter:         o.Filter,
		ExcludeFilter:  o.ExcludeFilter,
		ExcludeType:    o.ExcludeType,
		TestTimeout:    o.TestTimeout,
		MaxFailedTimes: o.MaxFailedTimes,
		EmptyFallback:  fallback,
		Providers:      providers,
	}, o.filters)
}

// NewGroupBase retains the must-compile contract for direct callers.
func NewGroupBase(opt GroupBaseOption) *GroupBase {
	gb, err := newGroupBase(opt, nil)
	if err != nil {
		panic(err)
	}
	return gb
}

func newGroupBase(opt GroupBaseOption, filters *groupFilters) (*GroupBase, error) {
	if filters == nil {
		var err error
		filters, err = compileGroupFilters(opt.Filter, opt.ExcludeFilter)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", opt.Name, err)
		}
	}
	var excludeTypeArray []string
	if opt.ExcludeType != "" {
		excludeTypeArray = strings.Split(opt.ExcludeType, "|")
	}

	gb := &GroupBase{
		Base:              outbound.NewBase(outbound.BaseOption{Name: opt.Name, Type: opt.Type}),
		hidden:            opt.Hidden,
		icon:              opt.Icon,
		filterRegs:        filters.include,
		excludeFilterRegs: filters.exclude,
		excludeTypeArray:  excludeTypeArray,
		providers:         opt.Providers,
		failedTesting:     atomic.NewBool(false),
		testTimeout:       opt.TestTimeout,
		maxFailedTimes:    opt.MaxFailedTimes,
		emptyFallback:     opt.EmptyFallback,
	}

	if gb.testTimeout == 0 {
		gb.testTimeout = 5000
	}
	if gb.maxFailedTimes == 0 {
		gb.maxFailedTimes = 5
	}

	return gb, nil
}

func (gb *GroupBase) Hidden() bool {
	return gb.hidden
}

func (gb *GroupBase) Icon() string {
	return gb.icon
}

func (gb *GroupBase) EmptyFallback() C.Proxy {
	return gb.emptyFallback
}

func (gb *GroupBase) Touch() {
	for _, pd := range gb.providers {
		pd.Touch()
	}
}

func (gb *GroupBase) collectProxies() []C.Proxy {
	var proxies []C.Proxy
	var ordered [][]C.Proxy
	if len(gb.filterRegs) > 1 {
		// One bucket per expression, plus unmatched explicit entries last.
		ordered = make([][]C.Proxy, len(gb.filterRegs)+1)
	}
	seen := make(map[string]struct{})
	for _, pd := range gb.providers {
		// Match all expressions against one version of this provider.
		items := pd.Proxies()
		if len(gb.filterRegs) == 0 {
			proxies = append(proxies, items...)
			continue
		}
		explicit := pd.VehicleType() == P.Compatible
		if explicit && (ordered == nil || len(gb.providers) == 1) {
			proxies = append(proxies, items...)
			continue
		}
		// Only multiple filters reorder and deduplicate across providers.
		if ordered == nil {
			clear(seen)
		}
		for _, p := range items {
			name := p.Name()
			if _, ok := seen[name]; ok {
				continue
			}
			i := slices.IndexFunc(gb.filterRegs, func(re *regexp2.Regexp) bool {
				match, _ := re.MatchString(name)
				return match
			})
			if i < 0 {
				if !explicit {
					continue
				}
				i = len(gb.filterRegs)
			}
			seen[name] = struct{}{}
			if ordered == nil {
				proxies = append(proxies, p)
			} else {
				ordered[i] = append(ordered[i], p)
			}
		}
	}
	for _, bucket := range ordered {
		proxies = append(proxies, bucket...)
	}
	return proxies
}

func (gb *GroupBase) GetProxies(touch bool) []C.Proxy {
	providerVersions := make([]uint32, len(gb.providers))
	for i, pd := range gb.providers {
		if touch { // touch first
			pd.Touch()
		}
		providerVersions[i] = pd.Version()
	}

	// thread safe
	gb.getProxiesMutex.Lock()
	defer gb.getProxiesMutex.Unlock()

	// return the cached proxies if version not changed
	if slices.Equal(providerVersions, gb.providerVersions) {
		return gb.providerProxies
	}

	proxies := gb.collectProxies()
	if len(gb.excludeFilterRegs) > 0 || len(gb.excludeTypeArray) > 0 {
		// collectProxies owns the slice, so exclusions need no extra copy.
		proxies = slices.DeleteFunc(proxies, func(p C.Proxy) bool {
			if len(gb.excludeFilterRegs) > 0 {
				name := p.Name()
				for _, re := range gb.excludeFilterRegs {
					if match, _ := re.MatchString(name); match {
						return true
					}
				}
			}
			if len(gb.excludeTypeArray) > 0 {
				kind := p.Type().String()
				return slices.ContainsFunc(gb.excludeTypeArray, func(exclude string) bool {
					return strings.EqualFold(kind, exclude)
				})
			}
			return false
		})
	}

	if len(proxies) == 0 {
		return []C.Proxy{gb.EmptyFallback()}
	}

	// only cache when proxies not empty
	gb.providerVersions = providerVersions
	gb.providerProxies = proxies

	return proxies
}

// Share the budget across requests: testing several groups at once must not
// multiply the number of handshakes competing with normal router traffic.
var groupURLTestLimiter = semaphore.NewWeighted(10)

func (gb *GroupBase) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16], timeout time.Duration) (map[string]uint16, error) {
	var wg sync.WaitGroup
	var lock sync.Mutex
	proxies := gb.GetProxies(false)
	mp := make(map[string]uint16, len(proxies))

	for _, proxy := range proxies {
		if err := groupURLTestLimiter.Acquire(ctx, 1); err != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer groupURLTestLimiter.Release(1)
			if ctx.Err() != nil {
				return
			}
			// Start the per-node deadline only after admission. Queueing is not
			// part of either the node's latency or its timeout budget.
			probeCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			delay, err := proxy.URLTest(probeCtx, url, expectedStatus)
			if err == nil {
				lock.Lock()
				mp[proxy.Name()] = delay
				lock.Unlock()
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return mp, err
	}

	if len(mp) == 0 {
		return mp, errors.New("get delay: all proxies timeout")
	}
	return mp, nil
}

func (gb *GroupBase) onDialFailed(adapterType C.AdapterType, err error, fn func()) {
	if adapterType == C.Direct || adapterType == C.Compatible || adapterType == C.Reject || adapterType == C.Pass || adapterType == C.RejectDrop {
		return
	}

	if errors.Is(err, C.ErrNotSupport) {
		return
	}

	go func() {
		if strings.Contains(err.Error(), "connection refused") {
			fn()
			return
		}

		var trigger bool
		gb.failedTestMux.Lock()
		gb.failedTimes++
		if gb.failedTimes == 1 {
			log.Debugln("ProxyGroup: %s first failed", gb.Name())
			gb.failedTime = time.Now()
		} else {
			if time.Since(gb.failedTime) > time.Duration(gb.testTimeout)*time.Millisecond {
				gb.failedTimes = 0
				gb.failedTestMux.Unlock()
				return
			}

			log.Debugln("ProxyGroup: %s failed count: %d", gb.Name(), gb.failedTimes)
			if gb.failedTimes >= gb.maxFailedTimes {
				log.Warnln("because %s failed multiple times, activate health check", gb.Name())
				trigger = true
			}
		}
		gb.failedTestMux.Unlock()

		if trigger {
			fn()
		}
	}()
}

func (gb *GroupBase) healthCheck() {
	// CAS so that only one goroutine actually runs the health check even when
	// several onDialFailed goroutines trip it at the same time.
	if !gb.failedTesting.CompareAndSwap(false, true) {
		return
	}

	wg := sync.WaitGroup{}
	for _, proxyProvider := range gb.providers {
		wg.Add(1)
		proxyProvider := proxyProvider
		go func() {
			defer wg.Done()
			proxyProvider.HealthCheck()
		}()
	}

	wg.Wait()

	gb.failedTesting.Store(false)
	gb.failedTestMux.Lock()
	gb.failedTimes = 0
	gb.failedTestMux.Unlock()
}

func (gb *GroupBase) onDialSuccess() {
	if gb.failedTesting.Load() {
		return
	}
	gb.failedTestMux.Lock()
	gb.failedTimes = 0
	gb.failedTestMux.Unlock()
}
