package updater

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/mmdb"
	C "github.com/metacubex/mihomo/constant"
)

func useTestHome(t *testing.T) string {
	t.Helper()
	old := C.Path.HomeDir()
	dir := t.TempDir()
	C.SetHomeDir(dir)
	t.Cleanup(func() { C.SetHomeDir(old) })
	return dir
}

// The database is memory mapped and read by every GEOIP rule. Replacing it must neither
// fault a lookup that is reading it nor answer one with a closed database.
func TestMMDBUpdateDuringLookups(t *testing.T) {
	home := useTestHome(t)
	v1, err := os.ReadFile(filepath.Join("..", "geodata", "testdata", "readable-no-description.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	v2 := append([]byte{}, v1...)
	v2[len(v2)-1] = 1 // another build epoch: valid, with a different hash
	if err := os.WriteFile(filepath.Join(home, "geoip.metadb"), v1, 0o644); err != nil {
		t.Fatal(err)
	}
	var served atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if served.Add(1)%2 == 1 {
			_, _ = w.Write(v2)
		} else {
			_, _ = w.Write(v1)
		}
	}))
	defer server.Close()
	oldURL := geodata.MmdbUrl()
	geodata.SetMmdbUrl(server.URL)
	defer geodata.SetMmdbUrl(oldURL)
	mmdb.ReloadIP()
	defer mmdb.ReloadIP()

	ip := net.ParseIP("1.2.3.4")
	if got := mmdb.LookupCode(ip); len(got) != 1 || got[0] != "cn" {
		t.Fatalf("fixture lookup = %v", got)
	}
	var misses atomic.Int64
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if len(mmdb.LookupCode(ip)) == 0 {
					misses.Add(1)
				}
			}
		})
	}
	for range 20 {
		if err := UpdateMMDB(); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	readers.Wait()
	if n := misses.Load(); n > 0 {
		t.Fatalf("%d lookups during the updates found no database", n)
	}
}

// A failed or skipped first update (the network is often not up at boot) must not end the
// periodic updates.
func TestGeoAutoUpdaterSurvivesFailedFirstUpdate(t *testing.T) {
	home := useTestHome(t)
	path := filepath.Join(home, "geoip.metadb")
	if err := os.WriteFile(path, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(path, old, old)

	updatingGeo.Store(true) // a manual update is running: the first update is skipped
	defer updatingGeo.Store(false)
	done := make(chan struct{})
	returned := make(chan struct{})
	go func() {
		runGeoUpdater(24*time.Hour, done)
		close(returned)
	}()
	select {
	case <-returned:
		t.Fatal("the periodic updates ended after one skipped update")
	case <-time.After(200 * time.Millisecond):
	}
	close(done)
	<-returned
}
