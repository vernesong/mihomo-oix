package resource

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/router"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/slowdown"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/fswatch"
	"github.com/samber/lo"
)

type (
	Parser[V any] func([]byte) (V, error)
	BundleFile    func() (fs.File, error)
)

var providerSlots = make(chan struct{}, router.Limit(2, 1))

// Include cache parsing, remote reads and background refreshes in one limit.
// The per-fetcher lock is always acquired first.
func enterProvider(ctx context.Context) error {
	if !router.Enabled() {
		return ctx.Err()
	}
	select {
	case providerSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func leaveProvider() {
	if router.Enabled() {
		<-providerSlots
	}
}

type Fetcher[V any] struct {
	ctx          context.Context
	ctxCancel    context.CancelFunc
	startup      atomic.TypedValue[Startup]
	name         string
	vehicle      P.Vehicle
	bundleFile   BundleFile
	updatedAt    atomic.TypedValue[time.Time]
	hash         utils.HashType
	parser       Parser[V]
	interval     time.Duration
	onUpdate     func(V)
	discard      func(V)
	loopMu       sync.Mutex
	pollStarted  bool
	watcher      *fswatch.Watcher
	loadBufMutex sync.Mutex
	backoff      slowdown.Backoff
}

func (f *Fetcher[V]) Name() string {
	return f.name
}

func (f *Fetcher[V]) Vehicle() P.Vehicle {
	return f.vehicle
}

func (f *Fetcher[V]) VehicleType() P.VehicleType {
	return f.vehicle.Type()
}

func (f *Fetcher[V]) UpdatedAt() time.Time {
	return f.updatedAt.Load()
}

// Startup is shared by proxy and rule providers in one configuration.
// Cached resources stay usable even after the remote download deadline.
type Startup struct {
	Deadline time.Time
	Ready    <-chan struct{}
}

func (f *Fetcher[V]) SetStartup(s Startup) { f.startup.Store(s) }

func (f *Fetcher[V]) Initial() (V, error) {
	s := f.startup.Load()
	ctx := f.ctx
	if !s.Deadline.IsZero() && f.vehicle.Type() == P.HTTP {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, s.Deadline)
		defer cancel()
	}
	contents, forceUpdate, err := f.loadInitial(ctx)
	// Even a failed remote read needs the pull loop to schedule its retry.
	if loopErr := f.startPullLoop(forceUpdate, s.Ready, err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)); loopErr != nil {
		return lo.Empty[V](), loopErr
	}
	return contents, err
}

func (f *Fetcher[V]) loadInitial(ctx context.Context) (V, bool, error) {
	// Serialize source selection and publication together. Otherwise a slow
	// bundle read can overwrite a newer Update or SideUpdate.
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()
	if err := enterProvider(ctx); err == nil {
		defer leaveProvider()
	} else if !errors.Is(err, context.DeadlineExceeded) {
		return lo.Empty[V](), false, err
	}
	// At the deadline only local work can proceed, still bounded by loadProvider.
	if err := f.ctx.Err(); err != nil {
		return lo.Empty[V](), false, err
	}
	path := f.vehicle.Path()
	if stat, err := os.Stat(path); err == nil {
		if buf, err := f.readCache(path, stat.Size()); errors.Is(err, errProviderSize) {
			log.Warnln("[Provider] %s cache exceeds size limit", f.Name())
		} else if err == nil {
			modTime := stat.ModTime()
			contents, _, err := f.loadBufLocked(buf, utils.MakeHash(buf), false, &modTime, lo.Empty[V](), false)
			if err == nil {
				return contents, time.Since(modTime) > f.interval, nil
			}
		}
	}

	if f.bundleFile != nil && f.ctx.Err() == nil {
		buf, modTime, err := f.readBundle()
		if err == nil {
			var contents V
			contents, _, err = f.loadBufLocked(buf, utils.MakeHash(buf), true, &modTime, lo.Empty[V](), false)
			if err == nil {
				log.Infoln("[Provider] %s extract successful from bundle file", f.Name())
				return contents, time.Since(modTime) > f.interval, nil
			}
		}
		log.Warnln("[Provider] %s read bundle file error: %s", f.Name(), err.Error())
	}

	contents, _, err := f.updateLocked(ctx)
	return contents, false, err
}

var errProviderSize = errors.New("provider exceeds size limit")

func (f *Fetcher[V]) localLimit() int64 {
	if h, ok := f.vehicle.(*HTTPVehicle); ok && router.Enabled() {
		return h.readLimit()
	}
	return 0
}

func (f *Fetcher[V]) readCache(path string, size int64) ([]byte, error) {
	limit := f.localLimit()
	if limit == 0 {
		return os.ReadFile(path)
	}
	if size > limit {
		return nil, errProviderSize
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return f.readLocal(file)
}

func (f *Fetcher[V]) readLocal(r io.Reader) ([]byte, error) {
	limit := f.localLimit()
	if limit > 0 {
		r = io.LimitReader(r, limit+1)
	}
	buf, err := io.ReadAll(r)
	if limit > 0 && int64(len(buf)) > limit {
		return nil, errProviderSize
	}
	return buf, err
}

func (f *Fetcher[V]) readBundle() ([]byte, time.Time, error) {
	file, err := f.bundleFile()
	if err != nil {
		return nil, time.Time{}, err
	}
	defer file.Close()
	buf, err := f.readLocal(file)
	if err != nil {
		return nil, time.Time{}, err
	}
	var modTime time.Time
	if stat, err := file.Stat(); err == nil {
		modTime = stat.ModTime()
	}
	return buf, modTime, nil
}

// SetDiscard releases parsed candidates that never become the published resource.
func (f *Fetcher[V]) SetDiscard(discard func(V)) { f.discard = discard }

func (f *Fetcher[V]) Update() (V, bool, error) {
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()
	if err := enterProvider(f.ctx); err != nil {
		return lo.Empty[V](), false, err
	}
	defer leaveProvider()
	return f.updateLocked(f.ctx)
}

func (f *Fetcher[V]) updateLocked(ctx context.Context) (V, bool, error) {
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			f.backoff.AddAttempt()
		}
		return lo.Empty[V](), false, err
	}
	var buf []byte
	var hash utils.HashType
	var contents V
	var parsed bool
	var err error
	if vehicle, ok := f.vehicle.(*HTTPVehicle); ok {
		buf, hash, err = vehicle.ReadValidated(ctx, f.hash, func(data []byte) error {
			if f.hash.Equal(utils.MakeHash(data)) {
				return nil
			}
			var parseErr error
			contents, parseErr = f.parser(data)
			parsed = parseErr == nil
			return parseErr
		}, true)
	} else {
		buf, hash, err = f.vehicle.Read(ctx, f.hash)
	}
	if err != nil {
		if parsed && f.discard != nil {
			f.discard(contents)
		}
		f.backoff.AddAttempt()
		return lo.Empty[V](), false, err
	}
	return f.loadBufLocked(buf, hash, f.vehicle.Type() != P.File, nil, contents, parsed)
}

func (f *Fetcher[V]) SideUpdate(buf []byte) (V, bool, error) {
	if limit := f.localLimit(); limit > 0 && int64(len(buf)) > limit {
		return lo.Empty[V](), false, errProviderSize
	}
	hash := utils.MakeHash(buf)
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()
	if err := enterProvider(f.ctx); err != nil {
		return lo.Empty[V](), false, err
	}
	defer leaveProvider()
	return f.loadBufLocked(buf, hash, true, nil, lo.Empty[V](), false)
}

func (f *Fetcher[V]) loadBufLocked(buf []byte, hash utils.HashType, updateFile bool, modTime *time.Time, contents V, parsed bool) (V, bool, error) {
	published := false
	defer func() {
		if parsed && !published && f.discard != nil {
			f.discard(contents)
		}
	}()

	if err := f.ctx.Err(); err != nil {
		return lo.Empty[V](), false, err
	}
	// Publish the source timestamp with the accepted contents, never after a
	// failed parse or outside the update lock.
	now := time.Now()
	if modTime == nil {
		modTime = &now
	}
	if f.hash.Equal(hash) {
		if updateFile {
			_ = os.Chtimes(f.vehicle.Path(), now, now)
		}
		f.updatedAt.Store(*modTime)
		f.backoff.Reset() // no error, reset backoff
		return lo.Empty[V](), true, nil
	}

	if buf == nil { // f.hash has been changed between f.vehicle.Read but should not happen (cause by concurrent)
		return lo.Empty[V](), true, nil
	}

	var err error
	if !parsed {
		contents, err = f.parser(buf)
		parsed = err == nil
	}
	if err != nil {
		f.backoff.AddAttempt() // add a failed attempt to backoff
		return lo.Empty[V](), false, err
	}
	if err := f.ctx.Err(); err != nil {
		return lo.Empty[V](), false, err
	}
	if updateFile {
		if writer, ok := f.vehicle.(interface {
			WriteContext(context.Context, []byte) error
		}); ok {
			err = writer.WriteContext(f.ctx, buf)
		} else {
			err = f.vehicle.Write(buf)
		}
		if err != nil {
			f.backoff.AddAttempt()
			return lo.Empty[V](), false, err
		}
	}
	if err := f.ctx.Err(); err != nil {
		return lo.Empty[V](), false, err
	}
	f.backoff.Reset()
	f.updatedAt.Store(*modTime)
	f.hash = hash

	if f.onUpdate != nil {
		f.onUpdate(contents)
	}

	published = true
	return contents, false, nil
}

func (f *Fetcher[V]) Close() error {
	f.ctxCancel()
	// Closing must not wait on a parser or vehicle write holding loadBufMutex.
	f.loopMu.Lock()
	defer f.loopMu.Unlock()
	if f.watcher != nil {
		_ = f.watcher.Close()
		f.watcher = nil
	}
	return nil
}

func (f *Fetcher[V]) pullLoop(forceUpdate bool) {
	if forceUpdate {
		log.Warnln("[Provider] %s not updated for a long time, force refresh", f.Name())
		f.updateWithLog()
	}
	remaining := min(f.interval, f.interval-time.Since(f.UpdatedAt()))
	timer := time.NewTimer(f.pullDelay(remaining))
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			f.updateWithLog()
			timer.Reset(f.pullDelay(f.interval))
		case <-f.ctx.Done():
			return
		}
	}
}

// A failed read may shorten the normal interval, but an overdue resource
// must still wait for backoff instead of immediately repeating that read.
func (f *Fetcher[V]) pullDelay(remaining time.Duration) time.Duration {
	if attempt := f.backoff.Attempt(); attempt > 0 {
		if delay := f.backoff.ForAttempt(attempt); remaining <= 0 || delay < remaining {
			return delay
		}
	}
	return remaining
}

func (f *Fetcher[V]) startPullLoop(forceUpdate bool, ready <-chan struct{}, deferred bool) error {
	f.loopMu.Lock()
	defer f.loopMu.Unlock()
	if err := f.ctx.Err(); err != nil {
		return err
	}
	if f.watcher != nil || f.pollStarted {
		return nil
	}
	if f.vehicle.Type() == P.File {
		watcher, err := fswatch.NewWatcher(fswatch.Options{
			Path:     []string{f.vehicle.Path()},
			Callback: f.updateCallback,
		})
		if err != nil {
			return err
		}
		if err := watcher.Start(); err != nil {
			return err
		}
		f.watcher = watcher
	} else if f.interval > 0 || deferred {
		f.pollStarted = true
		go func() {
			if ready != nil {
				select {
				case <-ready:
				case <-f.ctx.Done():
					return
				}
			}
			if f.interval == 0 {
				// A non-periodic resource still gets its one full attempt.
				f.updateWithLog()
				return
			}
			f.pullLoop(forceUpdate)
		}()
	}
	return nil
}

func (f *Fetcher[V]) updateCallback(path string) {
	f.updateWithLog()
}

func (f *Fetcher[V]) updateWithLog() {
	_, same, err := f.Update()
	if err != nil {
		log.Errorln("[Provider] %s pull error: %s", f.Name(), err.Error())
		return
	}

	if same {
		log.Debugln("[Provider] %s's content doesn't change", f.Name())
		return
	}

	log.Infoln("[Provider] %s's content update", f.Name())
}

func NewFetcher[V any](name string, interval time.Duration, vehicle P.Vehicle, bundleFile BundleFile, parser Parser[V], onUpdate func(V)) *Fetcher[V] {
	ctx, cancel := context.WithCancel(context.Background())
	minBackoff := 10 * time.Second
	if interval < minBackoff {
		minBackoff = interval
	}
	return &Fetcher[V]{
		ctx:        ctx,
		ctxCancel:  cancel,
		name:       name,
		bundleFile: bundleFile,
		vehicle:    vehicle,
		parser:     parser,
		onUpdate:   onUpdate,
		interval:   interval,
		backoff: slowdown.Backoff{
			Factor: 2,
			Jitter: false,
			Min:    minBackoff,
			Max:    interval,
		},
	}
}
