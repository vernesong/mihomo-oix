package resource

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/common/router"
	"github.com/metacubex/mihomo/common/utils"
	P "github.com/metacubex/mihomo/constant/provider"
)

type controlledVehicle struct {
	started  chan struct{}
	release  chan struct{}
	writeErr error
	reads    atomic.Int32
	err      error
}

func (v *controlledVehicle) Type() P.VehicleType { return P.HTTP }
func (v *controlledVehicle) Path() string        { return "" }
func (v *controlledVehicle) Url() string         { return "unused" }
func (v *controlledVehicle) Proxy() string       { return "" }
func (v *controlledVehicle) Read(context.Context, utils.HashType) ([]byte, utils.HashType, error) {
	v.reads.Add(1)
	data := []byte("valid")
	return data, utils.MakeHash(data), v.err
}

func (v *controlledVehicle) Write([]byte) error {
	if v.started != nil {
		close(v.started)
		<-v.release
	}
	return v.writeErr
}

func TestFetcherCloseDuringWriteDoesNotPublish(t *testing.T) {
	v := &controlledVehicle{started: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	defer once.Do(func() { close(v.release) })
	var published, discarded atomic.Int32
	f := NewFetcher("fixture", 0, v, nil, func(data []byte) (string, error) { return string(data), nil }, func(string) { published.Add(1) })
	f.SetDiscard(func(string) { discarded.Add(1) })
	defer f.Close()
	done := make(chan error, 1)
	go func() { _, _, err := f.Update(); done <- err }()
	select {
	case <-v.started:
	case <-time.After(time.Second):
		t.Fatal("write did not start")
	}
	_ = f.Close()
	once.Do(func() { close(v.release) })
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("update after close = %v", err)
	}
	if published.Load() != 0 || discarded.Load() != 1 {
		t.Fatalf("published=%d discarded=%d", published.Load(), discarded.Load())
	}
	before := v.reads.Load()
	if _, _, err := f.Update(); !errors.Is(err, context.Canceled) {
		t.Fatalf("closed update = %v", err)
	}
	if v.reads.Load() != before {
		t.Fatal("closed provider performed another read")
	}
}

func TestFetcherCloseDuringInitialDoesNotStartWatcher(t *testing.T) {
	path := filepath.Join(t.TempDir(), "provider")
	if err := os.WriteFile(path, []byte("valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	f := NewFetcher("fixture", 0, NewFileVehicle(path), func() (fs.File, error) {
		t.Error("closed fetcher attempted bundle extraction")
		return nil, context.Canceled
	}, func(data []byte) (string, error) {
		close(started)
		<-release
		return string(data), nil
	}, nil)
	defer f.Close()
	done := make(chan error, 1)
	go func() { _, err := f.Initial(); done <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("parser did not start")
	}
	_ = f.Close()
	close(release)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("initialization after close = %v", err)
	}
	if f.watcher != nil {
		t.Fatal("closed fetcher started a file watcher")
	}
}

func TestFetcherInitialOnlyDatesPublishedContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "provider")
	if err := os.WriteFile(path, []byte("local"), 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	for _, valid := range []bool{false, true} {
		var published time.Time
		var f *Fetcher[string]
		f = NewFetcher("fixture", 0, NewFileVehicle(path), nil, func(data []byte) (string, error) {
			if !valid {
				return "", errors.New("invalid provider")
			}
			return string(data), nil
		}, func(string) { published = f.UpdatedAt() })
		_, err := f.Initial()
		_ = f.Close()
		want := time.Time{}
		if valid {
			want = stamp
		}
		if (err == nil) != valid || !f.UpdatedAt().Equal(want) || !published.Equal(want) {
			t.Errorf("valid=%v: updated=%v published=%v err=%v, want %v", valid, f.UpdatedAt(), published, err, want)
		}
	}
}

func TestFetcherRepeatedInitialSharesPullLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := &controlledVehicle{}
		f := NewFetcher("fixture", time.Minute, v, nil, func(data []byte) (string, error) { return string(data), nil }, nil)
		defer f.Close()
		for range 2 {
			if _, err := f.Initial(); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		before := v.reads.Load()
		time.Sleep(time.Minute)
		synctest.Wait()
		after := v.reads.Load()
		if reads := after - before; reads != 1 {
			t.Errorf("reads in one refresh interval = %d, want 1", reads)
		}
		_ = f.Close()
		time.Sleep(time.Minute)
		if v.reads.Load() != after {
			t.Error("closed fetcher still polling")
		}
	})
}

func TestFetcherMetadataDuringUpdate(t *testing.T) {
	f := NewFetcher("fixture", 0, NewFileVehicle(filepath.Join(t.TempDir(), "provider")), nil, func(data []byte) (string, error) { return string(data), nil }, nil)
	defer f.Close()
	var work sync.WaitGroup
	work.Go(func() {
		for range 500 {
			if _, _, err := f.SideUpdate([]byte("valid")); err != nil {
				t.Error(err)
			}
		}
	})
	work.Go(func() {
		for range 500 {
			_ = f.UpdatedAt()
		}
	})
	work.Wait()
	if f.UpdatedAt().IsZero() {
		t.Fatal("update time not published")
	}
}

func TestPullLoopDoesNotImmediatelyRepeatAnOverdueRead(t *testing.T) {
	for _, mode := range []string{"forced-stale-refresh", "failed-initial-read", "failed-initial-write"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := &controlledVehicle{}
				switch mode {
				case "failed-initial-read":
					v.err = errors.New("download failed")
				case "failed-initial-write":
					v.writeErr = errors.New("write failed")
				}
				f := NewFetcher("fixture", time.Hour, v, nil, func(data []byte) (string, error) { return string(data), nil }, nil)
				defer f.Close()
				f.updatedAt.Store(time.Now().Add(-2 * time.Hour))
				force := mode == "forced-stale-refresh"
				delay := time.Hour
				if !force {
					if _, _, err := f.Update(); err == nil {
						t.Fatal("expected the first update to fail")
					}
					delay = f.backoff.ForAttempt(1)
				}
				go f.pullLoop(force)
				synctest.Wait()
				time.Sleep(delay - time.Nanosecond)
				if got := v.reads.Load(); got != 1 {
					t.Fatalf("reads before next interval = %d, want 1", got)
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if got := v.reads.Load(); got != 2 {
					t.Fatalf("reads at next interval = %d, want 2", got)
				}
			})
		})
	}
}

type queuedContext struct {
	context.Context
	queued chan struct{}
	once   sync.Once
}

func (c *queuedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.queued) })
	return c.Context.Done()
}

func TestRouterQueueCancellation(t *testing.T) {
	if !router.Enabled() {
		t.Skip("router process only")
	}
	for range cap(providerSlots) {
		if err := enterProvider(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer leaveProvider()
	}
	vehicle := new(controlledVehicle)
	f := NewFetcher("test", 0, vehicle, nil, func(data []byte) (string, error) { return string(data), nil }, nil)
	done := make(chan error, 1)
	wait := &queuedContext{Context: f.ctx, queued: make(chan struct{})}
	f.ctx = wait
	go func() { _, _, err := f.Update(); done <- err }()
	select {
	case <-wait.queued:
	case <-time.After(3 * time.Second):
		t.Fatal("not queued")
	}
	_ = f.Close()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || vehicle.reads.Load() != 0 {
			t.Fatalf("cancelled waiter performed work: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("provider waiting on a full queue did not close")
	}
}

func TestRouterCacheSize(t *testing.T) {
	if !router.Enabled() {
		t.Skip("router process only")
	}
	path := filepath.Join(t.TempDir(), "cache")
	if err := os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &HTTPVehicle{path: path, sizeLimit: 4}
	f := NewFetcher("test", 0, h, func() (fs.File, error) { return os.Open(path) }, func([]byte) (string, error) { t.Fatal("parsed oversized body"); return "", nil }, nil)
	defer f.Close()
	if _, err := f.readCache(path, 5); !errors.Is(err, errProviderSize) {
		t.Error(err)
	}
	if _, err := f.readCache(path, 3); !errors.Is(err, errProviderSize) {
		t.Error(err)
	}
	if _, _, err := f.readBundle(); !errors.Is(err, errProviderSize) {
		t.Error(err)
	}
	if _, _, err := f.SideUpdate([]byte("12345")); !errors.Is(err, errProviderSize) {
		t.Error(err)
	}
	h.sizeLimit = 5
	if b, err := f.readCache(path, 5); err != nil || string(b) != "12345" {
		t.Errorf("lost cache %v", err)
	}
}

func TestRouterStartupDeadline(t *testing.T) {
	if !router.Enabled() {
		t.Skip("router process only")
	}
	synctest.Test(t, func(t *testing.T) {
		ready := make(chan struct{})
		start := Startup{Deadline: time.Now().Add(-time.Second), Ready: ready}
		v := new(controlledVehicle)
		f := NewFetcher("test", 0, v, nil, func(b []byte) (string, error) { return string(b), nil }, nil)
		defer f.Close()
		f.SetStartup(start)
		for range cap(providerSlots) {
			if err := enterProvider(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.Initial(); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		for range cap(providerSlots) {
			leaveProvider()
		}
		synctest.Wait()
		if v.reads.Load() != 0 {
			t.Fatal("early pull")
		}
		close(ready)
		synctest.Wait()
		if v.reads.Load() != 1 {
			t.Fatal("lost non-periodic resource")
		}
	})
}
