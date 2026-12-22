package provider

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/router"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/sync/semaphore"
)

type HealthCheckOption struct {
	URL      string
	Interval uint
}

type healthCheckTask struct {
	url            string
	expectedStatus utils.IntRanges[uint16]
	filters        []*regexp2.Regexp
}

// Each proxy list owns its cancellation and one-second result cache.
type healthCheckBatch struct {
	ctx      context.Context
	cancel   context.CancelFunc
	proxies  []C.Proxy
	singleDo *singledo.Single[struct{}]
}

type HealthCheck struct {
	ctx            context.Context
	ctxCancel      context.CancelFunc
	url            string
	mu             sync.Mutex
	started        bool
	batch          *healthCheckBatch
	extra          map[string]healthCheckTask
	limiter        *semaphore.Weighted
	interval       time.Duration
	lazy           bool
	expectedStatus utils.IntRanges[uint16]
	lastTouch      atomic.TypedValue[time.Time]
	timeout        time.Duration
}

func (hc *HealthCheck) start() {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	if hc.started || hc.interval <= 0 || hc.ctx.Err() != nil {
		return
	}
	hc.started = true
	go hc.process()
}

func (hc *HealthCheck) process() {
	ticker := time.NewTicker(hc.interval)
	go hc.check()
	for {
		select {
		case <-ticker.C:
			lastTouch := hc.lastTouch.Load()
			since := time.Since(lastTouch)
			if !hc.lazy || since < hc.interval {
				hc.check()
			} else {
				log.Debugln("Skip once health check because we are lazy")
			}
		case <-hc.ctx.Done():
			ticker.Stop()
			return
		}
	}
}

func (hc *HealthCheck) setProxies(proxies []C.Proxy) {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	if hc.batch != nil {
		hc.batch.cancel()
		hc.batch = nil
	}
	if len(proxies) == 0 || hc.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(hc.ctx)
	hc.batch = &healthCheckBatch{
		ctx: ctx, cancel: cancel, proxies: proxies,
		singleDo: singledo.NewSingle[struct{}](time.Second),
	}
}

func (hc *HealthCheck) registerHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	url = strings.TrimSpace(url)
	if url == "" || url == hc.url {
		return
	}

	hc.mu.Lock()
	defer hc.mu.Unlock()
	// Groups sharing a URL need the union of their matches. An unfiltered
	// group covers every proxy. The first registration owns expectedStatus.
	task, exists := hc.extra[url]
	if !exists {
		task = healthCheckTask{url: url, expectedStatus: expectedStatus}
	}
	before := len(task.filters)
	if !exists || before != 0 {
		if err := task.addFilters(filter); err != nil {
			log.Warnln("Ignoring invalid health check filter")
			return
		}
	}
	if hc.interval == 0 {
		hc.interval = time.Duration(interval) * time.Second
	}
	if exists && len(task.filters) == before {
		return
	}
	hc.extra[url] = task
	if hc.batch != nil {
		hc.batch.singleDo.Reset()
	}
}

func (task *healthCheckTask) addFilters(filter string) error {
	unfiltered := true
	for pattern := range strings.SplitSeq(filter, "`") {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		unfiltered = false
		if slices.ContainsFunc(task.filters, func(re *regexp2.Regexp) bool { return re.String() == pattern }) {
			continue
		}
		re, err := regexp2.Compile(pattern, regexp2.None)
		if err != nil {
			return err
		}
		task.filters = append(task.filters, re)
	}
	if unfiltered {
		task.filters = nil
	}
	return nil
}

func (hc *HealthCheck) auto() bool {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	return hc.interval > 0 && hc.ctx.Err() == nil
}

func (hc *HealthCheck) touch() {
	hc.lastTouch.Store(time.Now())
}

func (hc *HealthCheck) check() {
	hc.mu.Lock()
	batch := hc.batch
	hc.mu.Unlock()
	if batch == nil || batch.ctx.Err() != nil {
		return
	}

	_, _, _ = batch.singleDo.Do(func() (struct{}, error) {
		// Snapshot registrations before scheduling. Never hold mu while a
		// network probe or the shared concurrency limit can block.
		hc.mu.Lock()
		tasks := make([]healthCheckTask, 0, 1+len(hc.extra))
		if hc.url != "" {
			tasks = append(tasks, healthCheckTask{url: hc.url, expectedStatus: hc.expectedStatus})
		}
		for _, task := range hc.extra {
			tasks = append(tasks, task)
		}
		hc.mu.Unlock()

		var id string
		if log.Enabled(log.DEBUG) {
			id = utils.NewUUIDV4().String()
			log.Debugln("Start New Health Checking {%s}", id)
		}
		var wg sync.WaitGroup
		for _, task := range tasks {
			hc.execute(batch, &wg, id, task)
		}
		wg.Wait()
		if id != "" {
			log.Debugln("Finish A Health Checking {%s}", id)
		}
		return struct{}{}, nil
	})
}

func (hc *HealthCheck) execute(batch *healthCheckBatch, wg *sync.WaitGroup, id string, task healthCheckTask) {
	for _, proxy := range batch.proxies {
		if batch.ctx.Err() != nil {
			return
		}
		if len(task.filters) != 0 && !slices.ContainsFunc(task.filters, func(re *regexp2.Regexp) bool {
			match, _ := re.MatchString(proxy.Name())
			return match
		}) {
			continue
		}
		if err := hc.limiter.Acquire(batch.ctx, 1); err != nil {
			return
		}
		wg.Go(func() {
			defer hc.limiter.Release(1)
			if batch.ctx.Err() != nil {
				return
			}
			ctx, cancel := context.WithTimeout(batch.ctx, hc.timeout)
			defer cancel()
			_, _ = proxy.URLTest(ctx, task.url, task.expectedStatus)
			if id != "" {
				log.Debugln("Health Checked, proxy: %s, alive: %t, delay: %d ms uid: {%s}", proxy.Name(), proxy.AliveForTestUrl(task.url), proxy.LastDelayForTestUrl(task.url), id)
			}
		})
	}
}

func (hc *HealthCheck) close() {
	hc.ctxCancel()
}

var routerChecks = semaphore.NewWeighted(int64(router.Limit(10, 5)))

func NewHealthCheck(proxies []C.Proxy, url string, timeout uint, interval uint, lazy bool, expectedStatus utils.IntRanges[uint16]) *HealthCheck {
	url = strings.TrimSpace(url)
	if url == "" {
		expectedStatus = nil
		interval = 0
	}
	if timeout == 0 {
		timeout = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())

	limiter := routerChecks
	if !router.Enabled() {
		limiter = semaphore.NewWeighted(10)
	}
	hc := &HealthCheck{
		ctx:            ctx,
		ctxCancel:      cancel,
		url:            url,
		timeout:        time.Duration(timeout) * time.Millisecond,
		extra:          make(map[string]healthCheckTask),
		interval:       time.Duration(interval) * time.Second,
		lazy:           lazy,
		expectedStatus: expectedStatus,
		limiter:        limiter,
	}
	hc.setProxies(proxies)
	return hc
}
