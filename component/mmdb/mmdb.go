package mmdb

import (
	"net"
	"sync"

	mihomoOnce "github.com/metacubex/mihomo/common/once"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/oschwald/maxminddb-golang"
)

type databaseType = uint8

const (
	typeMaxmind databaseType = iota
	typeSing
	typeMetaV0
)

var (
	ipReader  IPReader
	asnReader ASNReader
	ipOnce    sync.Once
	asnOnce   sync.Once

	// A lookup holds these for reading. The databases are memory mapped: replacing one
	// unmaps it, and a lookup still reading it would fault.
	ipMu  sync.RWMutex
	asnMu sync.RWMutex
)

// LookupCode returns the country codes of ip.
func LookupCode(ip net.IP) []string {
	ipMu.RLock()
	defer ipMu.RUnlock()
	return IPInstance().LookupCode(ip)
}

// LookupASN returns the AS number and organization of ip.
func LookupASN(ip net.IP) (string, string) {
	asnMu.RLock()
	defer asnMu.RUnlock()
	return ASNInstance().LookupASN(ip)
}

// ReplaceIP closes the country database, runs write to replace its file and loads the new
// one on the next lookup; no lookup runs meanwhile.
func ReplaceIP(write func() error) error {
	ipMu.Lock()
	defer ipMu.Unlock()
	if ipReader.Reader != nil {
		_ = ipReader.Close()
		ipReader = IPReader{}
	}
	defer mihomoOnce.Reset(&ipOnce)
	return write()
}

// ReplaceASN is ReplaceIP for the ASN database.
func ReplaceASN(write func() error) error {
	asnMu.Lock()
	defer asnMu.Unlock()
	if asnReader.Reader != nil {
		_ = asnReader.Close()
		asnReader = ASNReader{}
	}
	defer mihomoOnce.Reset(&asnOnce)
	return write()
}

func LoadFromBytes(buffer []byte) {
	ipOnce.Do(func() {
		mmdb, err := maxminddb.FromBytes(buffer)
		if err != nil {
			log.Fatalln("Can't load mmdb: %s", err.Error())
		}
		ipReader = IPReader{Reader: mmdb}
		switch mmdb.Metadata.DatabaseType {
		case "sing-geoip":
			ipReader.databaseType = typeSing
		case "Meta-geoip0":
			ipReader.databaseType = typeMetaV0
		default:
			ipReader.databaseType = typeMaxmind
		}
	})
}

func Verify(path string) bool {
	instance, err := maxminddb.Open(path)
	if err == nil {
		instance.Close()
	}
	return err == nil
}

func IPInstance() IPReader {
	ipOnce.Do(func() {
		mmdbPath := C.Path.MMDB()
		log.Infoln("Load MMDB file: %s", mmdbPath)
		mmdb, err := maxminddb.Open(mmdbPath)
		if err != nil {
			log.Fatalln("Can't load MMDB: %s", err.Error())
		}
		ipReader = IPReader{Reader: mmdb}
		switch mmdb.Metadata.DatabaseType {
		case "sing-geoip":
			ipReader.databaseType = typeSing
		case "Meta-geoip0":
			ipReader.databaseType = typeMetaV0
		default:
			ipReader.databaseType = typeMaxmind
		}
	})

	return ipReader
}

func ASNInstance() ASNReader {
	asnOnce.Do(func() {
		ASNPath := C.Path.ASN()
		log.Infoln("Load ASN file: %s", ASNPath)
		asn, err := maxminddb.Open(ASNPath)
		if err != nil {
			log.Fatalln("Can't load ASN: %s", err.Error())
		}
		asnReader = ASNReader{Reader: asn}
	})

	return asnReader
}

func ReloadIP() {
	ipMu.Lock()
	defer ipMu.Unlock()
	mihomoOnce.Reset(&ipOnce)
}

func ReloadASN() {
	asnMu.Lock()
	defer asnMu.Unlock()
	mihomoOnce.Reset(&asnOnce)
}
