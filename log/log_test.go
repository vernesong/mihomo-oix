package log

import (
	"sync"
	"testing"
	"time"
)

func TestChangingLevelDuringRuntimeLogging(t *testing.T) {
	previous := Level()
	t.Cleanup(func() { SetLevel(previous) })
	var workers sync.WaitGroup
	workers.Go(func() {
		for range 100 {
			SetLevel(WARNING)
			SetLevel(INFO)
		}
	})
	workers.Go(func() {
		for range 100 {
			_ = Level()
			Debugln("runtime log level test")
		}
	})
	workers.Wait()
}

// countingArg records whether an event that used it was formatted.
type countingArg struct{ formatted *int }

func (c countingArg) String() string {
	*c.formatted++
	return "arg"
}

func restoreLevel(t *testing.T) {
	previous := Level()
	t.Cleanup(func() { SetLevel(previous) })
}

func receive(t *testing.T, sub <-chan Event) Event {
	t.Helper()
	select {
	case event := <-sub:
		return event
	case <-time.After(5 * time.Second):
		t.Fatal("subscriber received no event")
		return Event{}
	}
}

func TestSuppressedEventIsNotBuilt(t *testing.T) {
	restoreLevel(t)
	SetLevel(WARNING)

	formatted := 0
	Debugln("%s", countingArg{&formatted})
	Infoln("%s", countingArg{&formatted})
	if formatted != 0 {
		t.Fatalf("events below the print level were formatted %d times with nobody observing them", formatted)
	}
	if Enabled(DEBUG) || Enabled(INFO) || !Enabled(WARNING) || !Enabled(ERROR) {
		t.Fatalf("Enabled disagrees with print level %s", Level())
	}

	SetLevel(SILENT)
	Errorln("%s", countingArg{&formatted})
	if formatted != 0 || Enabled(ERROR) {
		t.Fatal("silent level still builds error events")
	}
}

func TestSubscriberReceivesEventsBelowPrintLevel(t *testing.T) {
	restoreLevel(t)
	SetLevel(SILENT)

	sub := Subscribe()
	if !Enabled(DEBUG) {
		t.Fatal("a subscriber for every level must enable debug events")
	}
	Debugln("debug %d", 1)
	if event := receive(t, sub); event.LogLevel != DEBUG || event.Payload != "debug 1" {
		t.Fatalf("unexpected event %+v", event)
	}

	UnSubscribe(sub)
	if Enabled(ERROR) {
		t.Fatal("events stay enabled after the last subscriber left")
	}
	if _, open := <-sub; open {
		t.Fatal("subscription channel still open after UnSubscribe")
	}
	UnSubscribe(sub) // a second call must not disturb the bookkeeping
	formatted := 0
	Debugln("%s", countingArg{&formatted})
	if formatted != 0 {
		t.Fatal("event formatted after the last subscriber left")
	}
}

func TestSubscribeLevelOnlyEnablesWhatItCanUse(t *testing.T) {
	restoreLevel(t)
	SetLevel(ERROR)

	info := SubscribeLevel(INFO)
	defer UnSubscribe(info)

	formatted := 0
	Debugln("%s", countingArg{&formatted})
	if formatted != 0 {
		t.Fatal("an info subscriber must not force debug events to be built")
	}
	Infoln("info %s", "event")
	if event := receive(t, info); event.LogLevel != INFO || event.Payload != "info event" {
		t.Fatalf("unexpected event %+v", event)
	}

	// The most verbose subscriber decides, and leaving restores the previous floor.
	debug := SubscribeLevel(DEBUG)
	Debugln("debug event")
	for _, sub := range []<-chan Event{info, debug} {
		if event := receive(t, sub); event.LogLevel != DEBUG {
			t.Fatalf("unexpected event %+v", event)
		}
	}
	UnSubscribe(debug)
	if Enabled(DEBUG) || !Enabled(INFO) {
		t.Fatal("floor not restored after the debug subscriber left")
	}

	// Lowering the print level below every subscriber enables the lower events again.
	SetLevel(DEBUG)
	Debugln("printed %s", "debug")
	if event := receive(t, info); event.LogLevel != DEBUG {
		t.Fatalf("unexpected event %+v", event)
	}
}

// A suppressed call is made on every connection; it must not format, mask or hand the
// event to another goroutine.
func BenchmarkSuppressedDebug(b *testing.B) {
	restore := Level()
	defer SetLevel(restore)
	SetLevel(INFO)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			Debugln("[TCP] %s --> %s match %s using %s", "192.0.2.10:51234", "www.example.com:443", "DomainSuffix(example.com)", "node-01")
		}
	})
}

func TestRouterOutputBudget(t *testing.T) {
	var w outputWindow
	now := time.Now()
	if !w.allow(now, 16<<10) || w.allow(now, 1) || !w.allow(now.Add(time.Second), 1) {
		t.Fatal("log budget or refill failed")
	}
}
