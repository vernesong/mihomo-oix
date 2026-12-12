package geodata_test

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/component/geodata"
	_ "github.com/metacubex/mihomo/component/geodata/memconservative"
	"github.com/metacubex/mihomo/component/geodata/router"
	_ "github.com/metacubex/mihomo/component/geodata/standard"
	C "github.com/metacubex/mihomo/constant"

	"google.golang.org/protobuf/proto"
)

func useTestHome(t *testing.T) string {
	t.Helper()
	old := C.Path.HomeDir()
	dir := t.TempDir()
	C.SetHomeDir(dir)
	t.Cleanup(func() { C.SetHomeDir(old) })
	return dir
}

func writeTestGeoFiles(t *testing.T, home, geoIPFile, geoSiteFile string) {
	t.Helper()

	mmdbData, err := os.ReadFile("testdata/readable-no-description.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "Country.mmdb"), mmdbData, 0o644); err != nil {
		t.Fatal(err)
	}

	geoIPData, err := proto.Marshal(&router.GeoIPList{
		Entry: []*router.GeoIP{{
			CountryCode: "TEST",
			Cidr: []*router.CIDR{{
				Ip:     []byte{1, 2, 3, 0},
				Prefix: 24,
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, geoIPFile), geoIPData, 0o644); err != nil {
		t.Fatal(err)
	}

	geoSiteData, err := proto.Marshal(&router.GeoSiteList{
		Entry: []*router.GeoSite{{
			CountryCode: "TEST",
			Domain: []*router.Domain{{
				Type:  router.Domain_Domain,
				Value: "example.com",
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, geoSiteFile), geoSiteData, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMMDBLookupDoesNotAffectGeoIPLoader(t *testing.T) {
	cases := []struct {
		name        string
		geoIPFile   string
		geoSiteFile string
	}{
		{"default case", "GeoIP.dat", "GeoSite.dat"},
		{"lowercase on disk", "geoip.dat", "geosite.dat"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := useTestHome(t)
			writeTestGeoFiles(t, home, tc.geoIPFile, tc.geoSiteFile)

			if got := filepath.Base(C.Path.MMDB()); got != "Country.mmdb" {
				t.Fatalf("MMDB() base = %q, want Country.mmdb", got)
			}

			for _, loaderName := range []string{"memconservative", "standard"} {
				loader, err := geodata.GetGeoDataLoader(loaderName)
				if err != nil {
					t.Fatalf("%s: GetGeoDataLoader() error = %v", loaderName, err)
				}
				cidrs, err := loader.LoadGeoIP("test")
				if err != nil {
					t.Fatalf("%s: LoadGeoIP() after MMDB() error = %v", loaderName, err)
				}
				if len(cidrs) != 1 || cidrs[0].Prefix != 24 {
					t.Fatalf("%s: LoadGeoIP() = %v, want 1 /24 CIDR", loaderName, cidrs)
				}
				domains, err := loader.LoadGeoSite("test")
				if err != nil {
					t.Fatalf("%s: LoadGeoSite() error = %v", loaderName, err)
				}
				if len(domains) != 1 || domains[0].Value != "example.com" {
					t.Fatalf("%s: LoadGeoSite() = %v, want example.com", loaderName, domains)
				}
			}

			if err := geodata.Verify(C.GeoipName); err != nil {
				t.Fatalf("Verify(GeoipName) error = %v", err)
			}
			if err := geodata.Verify(C.GeositeName); err != nil {
				t.Fatalf("Verify(GeositeName) error = %v", err)
			}
			if C.GeoipName != "GeoIP.dat" {
				t.Fatalf("GeoipName = %q after MMDB(), want GeoIP.dat", C.GeoipName)
			}
			if C.GeositeName != "GeoSite.dat" {
				t.Fatalf("GeositeName = %q after MMDB(), want GeoSite.dat", C.GeositeName)
			}
		})
	}
}

func TestGeoPathLookupsDoNotRace(t *testing.T) {
	home := useTestHome(t)
	writeTestGeoFiles(t, home, "geoip.dat", "geosite.dat")

	const iterations = 50
	var wg sync.WaitGroup
	wg.Go(func() {
		for range iterations {
			if got := filepath.Base(C.Path.MMDB()); got != "Country.mmdb" {
				t.Errorf("MMDB() base = %q, want Country.mmdb", got)
				return
			}
		}
	})
	wg.Go(func() {
		for range iterations {
			if got := filepath.Base(C.Path.GeoIP()); got != "geoip.dat" {
				t.Errorf("GeoIP() base = %q, want geoip.dat", got)
				return
			}
		}
	})
	wg.Go(func() {
		for range iterations {
			if got := filepath.Base(C.Path.GeoSite()); got != "geosite.dat" {
				t.Errorf("GeoSite() base = %q, want geosite.dat", got)
				return
			}
		}
	})
	wg.Go(func() {
		for range iterations {
			if C.GeoipName != "GeoIP.dat" {
				t.Errorf("GeoipName = %q, want GeoIP.dat", C.GeoipName)
				return
			}
			if C.GeositeName != "GeoSite.dat" {
				t.Errorf("GeositeName = %q, want GeoSite.dat", C.GeositeName)
				return
			}
			if err := geodata.Verify(C.GeoipName); err != nil {
				t.Errorf("Verify(GeoipName) error = %v", err)
				return
			}
			if err := geodata.Verify(C.GeositeName); err != nil {
				t.Errorf("Verify(GeositeName) error = %v", err)
				return
			}
		}
	})
	wg.Wait()
}
