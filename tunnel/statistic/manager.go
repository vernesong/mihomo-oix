package statistic

import (
	"os"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/xsync"
	"github.com/metacubex/mihomo/component/memory"
)

var DefaultManager *Manager

func init() {
	DefaultManager = &Manager{
		uploadTemp:   atomic.NewInt64(0),
		downloadTemp: atomic.NewInt64(0),
		uploadBlip:   atomic.NewInt64(0),
		downloadBlip: atomic.NewInt64(0),
		pid:          int32(os.Getpid()),
	}

	go DefaultManager.handle()
}

type Manager struct {
	connections   xsync.Map[string, Tracker]
	smartTarget   xsync.Map[string, *xsync.Map[string, bool]]
	uploadTemp    atomic.Int64
	downloadTemp  atomic.Int64
	uploadBlip    atomic.Int64
	downloadBlip  atomic.Int64
	proxy, direct transferCounters
	pid           int32
	memory        atomic.Uint64
}

func (m *Manager) Join(c Tracker) {
	m.connections.Store(c.ID(), c)
	m.joinSmartTarget(c)
}

func (m *Manager) Leave(c Tracker) {
	m.connections.Delete(c.ID())
	m.leaveSmartTarget(c)
}

func (m *Manager) Get(id string) (c Tracker) {
	if value, ok := m.connections.Load(id); ok {
		c = value
	}
	return
}

func (m *Manager) Range(f func(c Tracker) bool) {
	m.connections.Range(func(key string, value Tracker) bool {
		return f(value)
	})
}

type transferCounters struct {
	upload, download atomic.Int64
}

type TrafficTotals struct {
	DirectUploadTotal   int64 `json:"directUploadTotal"`
	DirectDownloadTotal int64 `json:"directDownloadTotal"`
	ProxyUploadTotal    int64 `json:"proxyUploadTotal"`
	ProxyDownloadTotal  int64 `json:"proxyDownloadTotal"`
}

func (t TrafficTotals) Total() (int64, int64) {
	return t.DirectUploadTotal + t.ProxyUploadTotal, t.DirectDownloadTotal + t.ProxyDownloadTotal
}

func (m *Manager) Totals() TrafficTotals {
	return TrafficTotals{
		DirectUploadTotal: m.direct.upload.Load(), DirectDownloadTotal: m.direct.download.Load(),
		ProxyUploadTotal: m.proxy.upload.Load(), ProxyDownloadTotal: m.proxy.download.Load(),
	}
}

func (m *Manager) PushUploaded(size int64)   { m.pushUploaded(size, &m.proxy) }
func (m *Manager) PushDownloaded(size int64) { m.pushDownloaded(size, &m.proxy) }

func (m *Manager) pushUploaded(size int64, counters *transferCounters) {
	m.uploadTemp.Add(size)
	counters.upload.Add(size)
}

func (m *Manager) pushDownloaded(size int64, counters *transferCounters) {
	m.downloadTemp.Add(size)
	counters.download.Add(size)
}

func (m *Manager) Now() (up int64, down int64) {
	return m.uploadBlip.Load(), m.downloadBlip.Load()
}

func (m *Manager) Total() (up, down int64) {
	return m.Totals().Total()
}

func (m *Manager) Memory() uint64 {
	m.updateMemory()
	return m.memory.Load()
}

func (m *Manager) Snapshot() *Snapshot {
	var connections []*TrackerInfo
	m.Range(func(c Tracker) bool {
		connections = append(connections, c.Info())
		return true
	})
	totals := m.Totals()
	up, down := totals.Total()
	return &Snapshot{
		TrafficTotals: totals,
		UploadTotal:   up,
		DownloadTotal: down,
		Connections:   connections,
		Memory:        m.memory.Load(),
	}
}

func (m *Manager) updateMemory() {
	stat, err := memory.GetMemoryInfo(m.pid)
	if err != nil {
		return
	}
	m.memory.Store(stat.RSS)
}

func (m *Manager) ResetStatistic() {
	m.uploadTemp.Store(0)
	m.uploadBlip.Store(0)
	m.direct.upload.Store(0)
	m.proxy.upload.Store(0)
	m.downloadTemp.Store(0)
	m.downloadBlip.Store(0)
	m.direct.download.Store(0)
	m.proxy.download.Store(0)
}

func (m *Manager) handle() {
	ticker := time.NewTicker(time.Second)

	for range ticker.C {
		m.uploadBlip.Store(m.uploadTemp.Swap(0))
		m.downloadBlip.Store(m.downloadTemp.Swap(0))
	}
}

type Snapshot struct {
	TrafficTotals
	DownloadTotal int64          `json:"downloadTotal"`
	UploadTotal   int64          `json:"uploadTotal"`
	Connections   []*TrackerInfo `json:"connections"`
	Memory        uint64         `json:"memory"`
}

func (m *Manager) joinSmartTarget(c Tracker) {
	info := c.Info()
	target := info.Metadata.SmartTarget

	if target == "" {
		return
	}

	id := c.ID()

	// inside Compute, like the removal in leaveSmartTarget: a separate load and store could
	// add the connection to a set the last leaving connection just removed from the map
	m.smartTarget.Compute(target, func(result *xsync.Map[string, bool], loaded bool) (*xsync.Map[string, bool], xsync.ComputeOp) {
		if !loaded {
			result = xsync.NewMap[string, bool]()
		}
		result.Store(id, true)
		return result, xsync.UpdateOp
	})
}

func (m *Manager) leaveSmartTarget(c Tracker) {
	info := c.Info()
	target := info.Metadata.SmartTarget

	if target == "" {
		return
	}

	id := c.ID()

	m.smartTarget.Compute(target, func(result *xsync.Map[string, bool], loaded bool) (*xsync.Map[string, bool], xsync.ComputeOp) {
		if loaded {
			result.Delete(id)
			if result.IsEmpty() {
				return result, xsync.DeleteOp
			}
			return result, xsync.UpdateOp
		}
		return result, xsync.CancelOp
	})
}

func (m *Manager) RangeSmartTarget(target string, fn func(id string) bool) {
	if result, ok := m.smartTarget.Load(target); ok {
		result.Range(func(id string, _ bool) bool {
			return fn(id)
		})
	}
}
