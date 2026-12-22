package lightgbm

import (
	"encoding/csv"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/smart"
	C "github.com/metacubex/mihomo/constant"
)

type testTree struct {
	feature   int
	threshold float64
	left      float64
	right     float64
}

// textModel writes a LightGBM text model of two-leaf trees: feature <= threshold -> left.
func textModel(trees []testTree, tail string) []byte {
	var b strings.Builder
	sizes := make([]string, len(trees))
	for i := range sizes {
		sizes[i] = "100"
	}
	fmt.Fprintf(&b, "tree\nversion=v3\nnum_class=1\nnum_tree_per_iteration=1\nlabel_index=0\nmax_feature_idx=%d\nobjective=regression\ntree_sizes=%s\n\n",
		MaxFeatureSize-1, strings.Join(sizes, " "))
	for i, tree := range trees {
		fmt.Fprintf(&b, "Tree=%d\nnum_leaves=2\nnum_cat=0\nsplit_feature=%d\nsplit_gain=1\nthreshold=%g\ndecision_type=2\nleft_child=-1\nright_child=-2\nleaf_value=%g %g\nleaf_count=1 1\ninternal_value=0\ninternal_count=2\nshrinkage=1\n\n\n",
			i, tree.feature, tree.threshold, tree.left, tree.right)
	}
	b.WriteString("end of trees\n\n")
	b.WriteString(tail)
	return []byte(b.String())
}

// scaledModel splits on the scaled value of slot 0 (success): with the scaler
// (success-100)/10 the test input (success=50) takes the left leaf 0.9, unscaled it takes
// the right leaf 0.1.
func scaledModel(enabled bool, definitions string) []byte {
	var order strings.Builder
	for i := 0; i < MaxFeatureSize; i++ {
		fmt.Fprintf(&order, "%d=%s\n", i, defaultFeatureOrder[i])
	}
	return textModel([]testTree{{0, 0.5, 0.9, 0.1}}, fmt.Sprintf(
		"[transforms]\ntransform=%v\n[order]\n%s[/order]\n[definitions]\n%s[/definitions]\n[/transforms]\n",
		enabled, order.String(), definitions))
}

const successScaler = "std_type=StandardScaler\nstd_features=0\nstd_mean=100\nstd_scale=10\n"

func writeModel(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Model.bin")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadTestModel(t *testing.T, data []byte) *WeightModel {
	t.Helper()
	m := &WeightModel{}
	if err := m.loadModel(writeModel(t, data)); err != nil {
		t.Fatalf("loadModel: %v", err)
	}
	return m
}

func testInput() *smart.ModelInput {
	return &smart.ModelInput{
		Success: 50, Failure: 2, ConnectTime: 180, Latency: 220,
		UploadTotal: 0.04, HistoryUploadTotal: 12, MaxuploadRate: 60, HistoryMaxUploadRate: 900,
		DownloadTotal: 1.3, HistoryDownloadTotal: 480, MaxdownloadRate: 2400, HistoryMaxDownloadRate: 9000,
		ConnectionDuration: 0.4, HistoryConnectionDuration: 1.1, LastUsed: time.Now().Unix() - 30,
		IsTCP: true, CumulLossRate: 0.004, EmaLossRate: 0.003,
		DestIPASN: "AS64500 Example Hosting LLC", Host: "static.assets.example.org", DestIP: "203.0.113.7",
		DestPort: 443, DestGeoIP: []string{"US"}, ExitRegion: "JP", ExitASN: "AS64501 Example Transit",
		GroupName: "Smart", NodeName: "node-01",
	}
}

func testMetadata() *C.Metadata {
	return &C.Metadata{
		NetWork: C.TCP, Host: "static.assets.example.org", DstIP: netip.MustParseAddr("203.0.113.7"),
		DstPort: 443, DstGeoIP: []string{"US"}, DstIPASN: "AS64500 Example Hosting LLC",
	}
}

func heuristicWeight(input *smart.ModelInput) float64 {
	weight, _ := smart.CalculateWeight(input, 1)
	return weight
}

func useTempHome(t *testing.T) string {
	t.Helper()
	previous := C.Path.HomeDir()
	dir := t.TempDir()
	C.SetHomeDir(dir)
	t.Cleanup(func() {
		CloseAllCollectors()
		C.SetHomeDir(previous)
	})
	return dir
}

func TestModelLoadsAfterFailedFirstDownload(t *testing.T) {
	dir := useTempHome(t)
	previousURL := LgbmUrl()
	modelOnce = sync.Once{}
	smartModel.Store(nil)
	t.Cleanup(func() {
		SetLgbmUrl(previousURL)
		modelOnce = sync.Once{}
		smartModel.Store(nil)
	})

	ReloadModel() // nothing to reload before the first GetModel

	SetLgbmUrl("http://127.0.0.1:1/Model.bin") // refused at once
	m := GetModel()
	if m == nil {
		t.Fatal("GetModel returned nil: a model fetched later could never reach the groups")
	}
	in := testInput()
	if got, predicted := m.PredictWeight(in, 1); predicted || got != heuristicWeight(in) {
		t.Fatalf("PredictWeight without a model = (%v, %v), want the built-in weight %v", got, predicted, heuristicWeight(in))
	}

	// what the updater does once a download succeeds
	if err := os.WriteFile(filepath.Join(dir, "Model.bin"), textModel([]testTree{{0, 0.5, 0.1, 0.9}}, ""), 0o644); err != nil {
		t.Fatal(err)
	}
	ReloadModel()

	if GetModel() != m {
		t.Fatal("GetModel returned another instance after the reload")
	}
	if got, predicted := m.PredictWeight(in, 1); !predicted || got != 0.9 {
		t.Fatalf("PredictWeight after the reload = (%v, %v), want (0.9, true)", got, predicted)
	}
}

func TestFailedReloadKeepsPreviousModel(t *testing.T) {
	path := writeModel(t, scaledModel(true, successScaler))
	m := &WeightModel{}
	if err := m.loadModel(path); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte("tree\nversion=v3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.loadModel(path); err == nil {
		t.Fatal("a truncated model was accepted")
	}
	if got, predicted := m.PredictWeight(testInput(), 1); !predicted || got != 0.9 {
		t.Fatalf("PredictWeight after a failed reload = (%v, %v), want the previous model's (0.9, true)", got, predicted)
	}
}

func TestUnusableTransformsRejectModel(t *testing.T) {
	in := testInput()
	if got, predicted := loadTestModel(t, scaledModel(true, successScaler)).PredictWeight(in, 1); !predicted || got != 0.9 {
		t.Fatalf("intact transforms: PredictWeight = (%v, %v), want (0.9, true)", got, predicted)
	}

	cases := map[string]string{
		"unknown scaler type":  successScaler + "mm_type=MinMaxScaler\nmm_features=1\nmm_min=0\nmm_max=1\n",
		"unparsable parameter": "std_type=StandardScaler\nstd_features=0\nstd_mean=100\nstd_scale=1O\n",
		"zero scale":           "std_type=StandardScaler\nstd_features=0,1\nstd_mean=100,0\nstd_scale=10,0\n",
		"infinite scale":       "std_type=StandardScaler\nstd_features=0\nstd_mean=100\nstd_scale=Inf\n",
		"missing parameter":    "std_type=StandardScaler\nstd_features=0\nstd_scale=10\n",
		"index out of range":   "std_type=StandardScaler\nstd_features=64\nstd_mean=100\nstd_scale=10\n",
	}
	for name, definitions := range cases {
		t.Run(name, func(t *testing.T) {
			data := scaledModel(true, definitions)
			if err := ValidateModel(data); err == nil {
				t.Fatal("ValidateModel accepted a model whose transforms cannot be applied; a download would replace a working model with it")
			}
			m := &WeightModel{}
			if err := m.loadModel(writeModel(t, data)); err == nil {
				t.Fatal("loadModel accepted the model")
			}
			// the trees are never evaluated on unscaled features
			if got, predicted := m.PredictWeight(in, 1); predicted || got != heuristicWeight(in) {
				t.Fatalf("PredictWeight = (%v, %v), want the built-in weight %v", got, predicted, heuristicWeight(in))
			}
		})
	}

	// transforms that are switched off are never applied, so their content cannot matter
	if got, predicted := loadTestModel(t, scaledModel(false, cases["unknown scaler type"])).PredictWeight(in, 1); !predicted || got != 0.1 {
		t.Fatalf("disabled transforms: PredictWeight = (%v, %v), want the unscaled (0.1, true)", got, predicted)
	}
}

func TestIncompatibleFeatureOrderUsesBuiltInWeights(t *testing.T) {
	data := []byte(strings.Replace(string(scaledModel(true, successScaler)), "0=success\n", "0=renamed\n", 1))
	m := loadTestModel(t, data)
	in := testInput()
	if got, predicted := m.PredictWeight(in, 1); predicted || got != heuristicWeight(in) {
		t.Fatalf("PredictWeight = (%v, %v), want the built-in weight %v", got, predicted, heuristicWeight(in))
	}
}

func TestMalformedModelIsAnErrorNotAPanic(t *testing.T) {
	inconsistentTree := []byte("tree\nversion=v3\nnum_class=1\nnum_tree_per_iteration=1\nlabel_index=0\nmax_feature_idx=31\nobjective=regression\ntree_sizes=100\n\n" +
		"Tree=0\nnum_leaves=3\nnum_cat=0\nsplit_feature=0\nthreshold=0.5\ndecision_type=2\nleft_child=-1\nright_child=1\nleaf_value=0.1 0.2 0.3\nshrinkage=1\n\n\nend of trees\n")
	cases := map[string][]byte{
		"tree arrays disagree":        inconsistentTree,
		"end marker before the start": textModel([]testTree{{0, 0.5, 0.9, 0.1}}, "[/transforms]\n[transforms]\ntransform=true\n"),
		"start marker only":           textModel([]testTree{{0, 0.5, 0.9, 0.1}}, "[transforms]\ntransform=true\n"),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateModel(data); err == nil {
				t.Fatal("ValidateModel accepted the model")
			}
			if err := new(WeightModel).loadModel(writeModel(t, data)); err == nil {
				t.Fatal("loadModel accepted the model")
			}
		})
	}
}

func TestPredictPanicFallsBackAndDropsModel(t *testing.T) {
	// the split reads slot 40 of a 32 slot model: it loads, and indexes out of range on predict
	m := loadTestModel(t, textModel([]testTree{{40, 0.5, 0.9, 0.1}}, ""))
	in := testInput()

	for attempt := 1; attempt <= 2; attempt++ {
		if got, predicted := m.PredictWeight(in, 1); predicted || got != heuristicWeight(in) {
			t.Fatalf("attempt %d: PredictWeight = (%v, %v), want the built-in weight %v", attempt, got, predicted, heuristicWeight(in))
		}
	}
	m.mutex.RLock()
	dropped := m.model == nil
	m.mutex.RUnlock()
	if !dropped {
		t.Fatal("a model that panicked is still evaluated on every connection")
	}
}

func TestNonFinitePredictionFallsBack(t *testing.T) {
	m := loadTestModel(t, textModel([]testTree{{0, 0.5, 1e308, 1e308}, {0, 0.5, 1e308, 1e308}}, ""))
	in := testInput()
	if got, predicted := m.PredictWeight(in, 1); predicted || got != heuristicWeight(in) {
		t.Fatalf("PredictWeight = (%v, %v), want the built-in weight %v", got, predicted, heuristicWeight(in))
	}
}

func TestFutureLastUsedIsNotNaN(t *testing.T) {
	in := testInput()
	in.LastUsed = time.Now().Unix() + 3600 // written before the clock stepped back
	for slot, value := range prepareFeatures(in) {
		if math.IsNaN(value) || math.IsInf(value, 0) {
			t.Fatalf("feature slot %d (%s) is %v", slot, defaultFeatureOrder[slot], value)
		}
	}
}

func TestConcurrentReloadAndPredict(t *testing.T) {
	path := writeModel(t, scaledModel(true, successScaler))
	m := &WeightModel{}
	if err := m.loadModel(path); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			in := testInput()
			for {
				select {
				case <-stop:
					return
				default:
					if got, predicted := m.PredictWeight(in, 1); !predicted || got != 0.9 {
						t.Errorf("PredictWeight during a reload = (%v, %v), want (0.9, true)", got, predicted)
						return
					}
				}
			}
		})
	}
	workers.Go(func() {
		for i := range 200 {
			SetLgbmUrl(fmt.Sprint("https://example.invalid/", i))
			_ = LgbmUrl()
		}
	})
	for range 50 {
		if err := m.loadModel(path); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	workers.Wait()
}

// readSamples returns the data rows of the training file and how many of them are malformed.
func readSamples(t *testing.T, path string) (rows int, malformed int) {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	reader := csv.NewReader(file)
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("training data is not valid CSV: %v", err)
	}
	if len(records) == 0 || records[0][0] != "success" {
		t.Fatalf("training data has no header row: %v", records)
	}
	for _, record := range records[1:] {
		rows++
		if len(record) != expectedColumns {
			malformed++
		}
	}
	return rows, malformed
}

// loadConfig repeats what one config load does to the collector: the general options are
// applied for parsing, rolled back, and applied again, the previous groups are closed in
// between, and the new groups pick the collector up while parsing.
func loadConfig() *DataCollector {
	InitCollector(100)
	groups := GetCollector()
	InitCollector(100)
	CloseAllCollectors()
	InitCollector(100)
	return groups
}

func TestCollectorKeepsSamplesAcrossReloadAndShutdown(t *testing.T) {
	dir := useTempHome(t)
	path := filepath.Join(dir, "smart_weight_data.csv")

	oldGroups := loadConfig()
	for range 30 {
		oldGroups.AddSample(testInput(), testMetadata(), 0.9, "LightGBM")
	}

	// a reload: connections opened before it still report through the old groups
	newGroups := loadConfig()
	const pairs = 300
	for range pairs {
		oldGroups.AddSample(testInput(), testMetadata(), 0.9, "LightGBM")
		newGroups.AddSample(testInput(), testMetadata(), 0.9, "Traditional")
	}

	CloseAllCollectors() // shutdown
	if rows, malformed := readSamples(t, path); rows != 30+2*pairs || malformed != 0 {
		t.Fatalf("after shutdown: %d of %d samples on disk, %d malformed", rows, 30+2*pairs, malformed)
	}

	// a connection that closes after the shutdown flush is still recorded
	newGroups.AddSample(testInput(), testMetadata(), 0.9, "Traditional")
	CloseAllCollectors()
	if rows, malformed := readSamples(t, path); rows != 30+2*pairs+1 || malformed != 0 {
		t.Fatalf("after reopening: %d of %d samples on disk, %d malformed", rows, 30+2*pairs+1, malformed)
	}
}

func TestCollectorWritesHeaderIntoEmptyFile(t *testing.T) {
	dir := useTempHome(t)
	path := filepath.Join(dir, "smart_weight_data.csv")
	if err := os.WriteFile(path, nil, 0o644); err != nil { // the file was emptied to reset it
		t.Fatal(err)
	}

	InitCollector(1)
	GetCollector().AddSample(testInput(), testMetadata(), 0.9, "LightGBM")
	CloseAllCollectors()

	if rows, malformed := readSamples(t, path); rows != 1 || malformed != 0 {
		t.Fatalf("%d rows, %d malformed, want one complete row below the header", rows, malformed)
	}
}

func TestCollectorWithoutConfigurationDropsSamples(t *testing.T) {
	var unconfigured DataCollector
	unconfigured.AddSample(testInput(), testMetadata(), 0.9, "LightGBM")
	if unconfigured.file != nil || unconfigured.configured {
		t.Fatal("a collector without a data path opened a file")
	}
	var absent *DataCollector
	absent.AddSample(testInput(), testMetadata(), 0.9, "LightGBM")
	if err := absent.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCollectorSizeLimitFollowsConfiguration(t *testing.T) {
	dir := useTempHome(t)
	path := filepath.Join(dir, "smart_weight_data.csv")

	InitCollector(1)
	c := GetCollector()
	c.AddSample(testInput(), testMetadata(), 0.9, "LightGBM")

	c.mutex.Lock()
	c.smartCollectorSize = 1 // the file is already past this limit
	c.lastFileCheck = time.Time{}
	c.mutex.Unlock()
	c.AddSample(testInput(), testMetadata(), 0.9, "LightGBM")
	CloseAllCollectors()
	if rows, _ := readSamples(t, path); rows != 1 {
		t.Fatalf("%d rows on disk, the sample past the size limit must be dropped", rows)
	}

	InitCollector(1) // a reload that raises the limit resumes the collection
	c.AddSample(testInput(), testMetadata(), 0.9, "LightGBM")
	CloseAllCollectors()
	if rows, malformed := readSamples(t, path); rows != 2 || malformed != 0 {
		t.Fatalf("%d rows, %d malformed, want collection to resume under the raised limit", rows, malformed)
	}
}

func TestCachedFeaturesMatchComputed(t *testing.T) {
	for _, host := range []string{"static.assets.example.org", "www.netflix.com", "api.github.com", "192.0.2.1", "[2001:db8::1]", "a.b.cn", ""} {
		for range 2 { // computed, then cached
			if got, want := extractDomainTypeFeature(host), computeDomainTypeFeature(host); got != want {
				t.Fatalf("domain %q: cached %d, computed %d", host, got, want)
			}
		}
	}
	for _, asn := range []string{"AS15169 Google LLC", "AS64500 Example Hosting LLC", "AS13335 Cloudflare, Inc.", ""} {
		for range 2 {
			if got, want := extractASNFeature(asn), computeASNFeature(asn); got != want {
				t.Fatalf("asn %q: cached %d, computed %d", asn, got, want)
			}
		}
	}
}

func BenchmarkPrepareFeatures(b *testing.B) {
	input := testInput()
	b.ReportAllocs()
	for b.Loop() {
		_ = prepareFeatures(input)
	}
}
