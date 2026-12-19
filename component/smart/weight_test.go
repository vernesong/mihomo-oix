package smart

import (
	"math"
	"testing"
	"time"
)

func weightInput() *ModelInput {
	return &ModelInput{
		Success: 50, Failure: 2, ConnectTime: 20, Latency: 220,
		LastUsed: time.Now().Unix() - 30,
	}
}

// For UDP the connect share is what success rate and latency leave over. In the web scene
// (DNS, QUIC) they leave less than nothing, which used to reward a slow connect.
func TestUDPConnectTimeNeverRewardsSlowConnect(t *testing.T) {
	fast := weightInput()
	fast.IsUDP = true
	slow := weightInput()
	slow.IsUDP = true
	slow.ConnectTime = 3000

	fastWeight, _ := CalculateWeight(fast, 1)
	slowWeight, _ := CalculateWeight(slow, 1)
	if slowWeight > fastWeight {
		t.Fatalf("a 3000ms connect outranks a 20ms connect: %.6f > %.6f", slowWeight, fastWeight)
	}
}

// The first traffic band crosses zero near 10 bytes: a connection that moved one byte must
// not score below one that moved nothing.
func TestTinyTrafficNeverScoresBelowNone(t *testing.T) {
	const oneByte = 1.0 / (1024 * 1024)
	if factor := calculateTrafficFactor(oneByte, 0.001, 0.01, 0, 0, 0, true); factor < 0 {
		t.Fatalf("calculateTrafficFactor(1 byte) = %.6f", factor)
	}

	none := weightInput()
	none.IsTCP = true
	none.ConnectionDuration = 0.01
	tiny := *none
	tiny.DownloadTotal = oneByte

	noneWeight, _ := CalculateWeight(none, 1)
	tinyWeight, _ := CalculateWeight(&tiny, 1)
	if tinyWeight < noneWeight {
		t.Fatalf("1 byte scores %.6f, below the %.6f of 0 bytes", tinyWeight, noneWeight)
	}
}

// A weight is stored, averaged and sorted on: it has to stay finite and positive for any
// measurable connection.
func TestCalculateWeightIsFiniteAndPositive(t *testing.T) {
	floats := []float64{0, 1e-9, 1e-6, 0.005, 0.2, 1, 16, 120, 5000, 1e7, 1e12}
	millis := []int64{0, 1, 5, 99, 250, 5000, 1 << 40}
	losses := []float64{0, 0.01, 0.5, 1}
	lastUsed := time.Now().Unix() - 3*86400

	for _, udp := range []bool{false, true} {
		for _, failed := range []bool{false, true} {
			for _, up := range floats {
				for _, down := range floats {
					for _, duration := range floats {
						for _, rate := range floats {
							for _, ms := range millis {
								for _, loss := range losses {
									input := &ModelInput{
										Success: 3, Failure: 4, ConnectTime: ms, Latency: ms,
										UploadTotal: up, DownloadTotal: down, ConnectionDuration: duration,
										MaxuploadRate: rate, MaxdownloadRate: rate,
										HistoryMaxUploadRate: rate * 3, HistoryMaxDownloadRate: rate / 7,
										HistoryUploadTotal: up * 9, HistoryDownloadTotal: down * 9, HistoryConnectionDuration: duration * 5,
										LastUsed: lastUsed, IsUDP: udp, ConnectionFailed: failed,
										LossRate: loss, CumulLossRate: loss / 3, EmaLossRate: loss / 5,
									}
									if weight, _ := CalculateWeight(input, 1); math.IsNaN(weight) || math.IsInf(weight, 0) || weight <= 0 {
										t.Fatalf("CalculateWeight = %v for %+v", weight, *input)
									}
								}
							}
						}
					}
				}
			}
		}
	}
}
