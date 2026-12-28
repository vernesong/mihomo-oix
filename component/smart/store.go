package smart

import (
	"bytes"
	"encoding/json"
	"errors"
	"hash/crc32"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/bbolt"
)

const (
	OpSaveNodeState = iota
	OpSaveStats
	OpSavePrefetch
	OpSaveRanking
	OpSaveHostFailures
	OpDeleteData
)

const (
	KeyTypePrefetch     = "prefetch"
	KeyTypeNode         = "node"
	KeyTypeStats        = "stats"
	KeyTypeRanking      = "ranking"
	KeyTypeHostFailures = "failures"

	WeightTypeTCP = "tcp"
	WeightTypeUDP = "udp"

	// netScopePrefix marks a target key that stores a network scoped record.
	netScopePrefix = "udp|"
)

const (
	// initialScanCap keeps a scan that usually sees a handful of records from reserving room
	// for the whole limit; the map and the reservoir grow on demand.
	initialScanCap = 64
	// initialQueueCap keeps a re-created write queue from reserving room for a whole batch.
	initialQueueCap = 64
	// maxCachedViewBytes bounds one cached view: a group that big is scanned again when it is
	// asked for instead of being held in memory.
	maxCachedViewBytes = 256 << 10
)

var (
	db               *bbolt.DB
	bucketSmartStats = []byte("smart_stats")

	opQueue operationQueue

	// saveMu serializes batch saves and database deletions so an older batch
	// cannot overwrite a newer one or write back removed data.
	// Lock order: saveMu before opQueue.mu.
	saveMu sync.Mutex

	// nodeStateLocks stripe the read-modify-write of one node's state, so a writer that only
	// changes its own fields keeps the fields another writer set in between.
	nodeStateLocks [64]sync.Mutex
)

type (
	Store struct{}

	StoreOperation struct {
		Type    int
		KeyType string // used by OpDeleteData to identify the target key type
		Group   string
		Config  string
		Target  string
		Node    string
		Data    []byte

		key string // computed once when the operation enters the queue
		seq uint64 // set by the queue, tells a newer operation for the same key apart
	}

	// operationQueue holds one pending operation per key, so a repeated update of a node
	// replaces the queued one instead of growing the queue, and a key finds it right away.
	operationQueue struct {
		mu    sync.Mutex
		index map[string]int
		ops   []StoreOperation
		seq   uint64
		// saving holds the operations taken for a batch until the database has them: a
		// reader falling back to the database meanwhile would see the value they replace,
		// and a read-modify-write based on it would undo them.
		saving map[string]StoreOperation
	}
)

func NewStore(newdb *bbolt.DB) *Store {
	db = newdb
	InitCache()
	opQueue.reset()
	return &Store{}
}

// FormatDBKey joins the parts of a key with '/'. Group, node and target names may contain
// '/' themselves (a CIDR target, "HK 01 | IEPL/BGP"), so every part is escaped: a key then
// splits back into exactly its parts, and the prefix of one name never covers another.
// Names without '/' and '%' are stored as they always were.
func FormatDBKey(parts ...string) string {
	size := 5
	for _, part := range parts {
		if part != "" {
			size += 1 + len(part)
		}
	}
	var b strings.Builder
	b.Grow(size)
	b.WriteString("smart")
	for _, part := range parts {
		if part != "" {
			b.WriteByte('/')
			writeKeyPart(&b, part)
		}
	}
	return b.String()
}

func writeKeyPart(b *strings.Builder, part string) {
	if !strings.ContainsAny(part, "/%") {
		b.WriteString(part)
		return
	}
	for i := 0; i < len(part); i++ {
		switch part[i] {
		case '/':
			b.WriteString("%2F")
		case '%':
			b.WriteString("%25")
		default:
			b.WriteByte(part[i])
		}
	}
}

// keyPart reverses the escaping of one part of a key.
func keyPart(part string) string {
	if !strings.Contains(part, "%") {
		return part
	}
	return strings.NewReplacer("%2F", "/", "%25", "%").Replace(part)
}

// keyLeaf returns the last part of a key: the node or target it is about.
func keyLeaf(key string) string {
	return keyPart(key[strings.LastIndexByte(key, '/')+1:])
}

// underPrefix reports whether key is prefix itself or lies below it. Parts are escaped, so
// a record of group "Proxy-US" is never under the prefix of group "Proxy".
func underPrefix[K string | []byte](key K, prefix string) bool {
	if len(key) < len(prefix) || string(key[:len(prefix)]) != prefix {
		return false
	}
	return len(key) == len(prefix) || prefix == "" || prefix[len(prefix)-1] == '/' || key[len(prefix)] == '/'
}

func NetScopedTarget(target string, udp bool) string {
	if !udp || target == "" {
		return target
	}
	return netScopePrefix + target
}

func isNetScopedTarget(target string) bool {
	return strings.HasPrefix(target, netScopePrefix)
}

func formatOperationKey(op *StoreOperation) string {
	switch op.Type {
	case OpSaveNodeState:
		return FormatDBKey(KeyTypeNode, op.Config, op.Group, op.Node)
	case OpSaveStats:
		return FormatDBKey(KeyTypeStats, op.Config, op.Group, op.Target, op.Node)
	case OpSavePrefetch:
		return FormatDBKey(KeyTypePrefetch, op.Config, op.Group, op.Target)
	case OpSaveRanking:
		return FormatDBKey(KeyTypeRanking, op.Config, op.Group)
	case OpSaveHostFailures:
		return FormatDBKey(KeyTypeHostFailures, op.Config, op.Group, op.Target)
	case OpDeleteData:
		kt := op.KeyType
		if kt == "" {
			if op.Target != "" {
				kt = KeyTypeHostFailures
			} else if op.Node != "" {
				kt = KeyTypeNode
			} else {
				kt = KeyTypeRanking
			}
		}
		switch kt {
		case KeyTypeNode:
			return FormatDBKey(KeyTypeNode, op.Config, op.Group, op.Node)
		case KeyTypeStats:
			return FormatDBKey(KeyTypeStats, op.Config, op.Group, op.Target, op.Node)
		case KeyTypePrefetch:
			return FormatDBKey(KeyTypePrefetch, op.Config, op.Group, op.Target)
		case KeyTypeRanking:
			return FormatDBKey(KeyTypeRanking, op.Config, op.Group)
		default:
			return FormatDBKey(KeyTypeHostFailures, op.Config, op.Group, op.Target)
		}
	default:
		return ""
	}
}

func (op *StoreOperation) opKey() string {
	if op.key != "" {
		return op.key
	}
	return formatOperationKey(op)
}

func (q *operationQueue) reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ops = make([]StoreOperation, 0, minQueueCap())
	q.index = make(map[string]int, minQueueCap())
	q.saving = nil
}

// minQueueCap keeps the initial queue allocations small on purpose: they are re-created after
// every flush and only rarely hold as many operations as one batch allows.
func minQueueCap() int {
	threshold := GetBatchSaveThreshold()
	if threshold > initialQueueCap {
		return initialQueueCap
	}
	return threshold
}

func (q *operationQueue) size() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ops)
}

// append stores the operations and returns the batch to save once the queue is full.
func (q *operationQueue) append(operations []StoreOperation) []StoreOperation {
	threshold := GetBatchSaveThreshold()

	q.mu.Lock()
	defer q.mu.Unlock()

	if q.index == nil {
		q.index = make(map[string]int)
	}
	for _, op := range operations {
		key := formatOperationKey(&op)
		if key == "" {
			continue
		}
		q.seq++
		op.key = key
		op.seq = q.seq
		if pos, found := q.index[key]; found {
			q.ops[pos] = op
			continue
		}
		q.index[key] = len(q.ops)
		q.ops = append(q.ops, op)
	}

	if len(q.ops) < threshold {
		return nil
	}
	return q.takeLocked()
}

// takeLocked hands the queued operations to a batch, keeping them readable until saved.
func (q *operationQueue) takeLocked() []StoreOperation {
	ops := q.ops
	if q.saving == nil {
		q.saving = make(map[string]StoreOperation, len(ops))
	}
	for i := range ops {
		q.saving[ops[i].opKey()] = ops[i]
	}
	q.ops = nil // the caller keeps the slice, a reallocated queue must not share it
	q.index = make(map[string]int, minQueueCap())
	return ops
}

// filterSaving keeps only the operations of batch that are still the current
// in-flight entry in q.saving, skipping those superseded or removed.
func (q *operationQueue) filterSaving(batch []StoreOperation) []StoreOperation {
	q.mu.Lock()
	defer q.mu.Unlock()

	if len(q.saving) == 0 || len(batch) == 0 {
		return nil
	}
	current := make([]StoreOperation, 0, len(batch))
	for i := range batch {
		key := batch[i].opKey()
		if cur, ok := q.saving[key]; ok && cur.seq == batch[i].seq {
			current = append(current, batch[i])
		}
	}
	return current
}

// saved ends the visibility of a batch: the database now answers for its keys. An entry
// that a later batch replaced in the meantime stays.
func (q *operationQueue) saved(batch []StoreOperation) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := range batch {
		key := batch[i].opKey()
		if cur, ok := q.saving[key]; ok && cur.seq == batch[i].seq {
			delete(q.saving, key)
		}
	}
}

func (q *operationQueue) get(key string) (StoreOperation, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if pos, found := q.index[key]; found {
		return q.ops[pos], true
	}
	op, found := q.saving[key]
	return op, found
}

// snapshotPrefix lists the pending operations under prefix, the ones being saved first:
// a queued operation for the same key is newer and comes later.
func (q *operationQueue) snapshotPrefix(prefix string) []StoreOperation {
	q.mu.Lock()
	defer q.mu.Unlock()
	var matched []StoreOperation
	for key, op := range q.saving {
		if underPrefix(key, prefix) {
			matched = append(matched, op)
		}
	}
	for i := range q.ops {
		if underPrefix(q.ops[i].opKey(), prefix) {
			matched = append(matched, q.ops[i])
		}
	}
	return matched
}

// drain returns the queue once it reached the threshold, or unconditionally when forced.
func (q *operationQueue) drain(force bool) []StoreOperation {
	threshold := GetBatchSaveThreshold()

	q.mu.Lock()
	defer q.mu.Unlock()

	if len(q.ops) == 0 || (!force && len(q.ops) < threshold) {
		return nil
	}
	return q.takeLocked()
}

func (q *operationQueue) remove(match func(StoreOperation) bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	kept := q.ops[:0]
	for _, op := range q.ops {
		if match(op) {
			continue
		}
		kept = append(kept, op)
	}
	clear(q.ops[len(kept):])
	q.ops = kept
	q.index = make(map[string]int, len(q.ops))
	for i := range q.ops {
		if key := q.ops[i].opKey(); key != "" {
			q.index[key] = i
		}
	}
	for key, op := range q.saving {
		if match(op) {
			delete(q.saving, key)
		}
	}
}

func (s *Store) AppendToGlobalQueue(operations ...StoreOperation) {
	if len(operations) == 0 {
		return
	}

	snapshot := opQueue.append(operations)
	if len(snapshot) == 0 {
		return
	}
	go s.saveBatch(snapshot)
}

func (s *Store) saveBatch(ops []StoreOperation) {
	saveMu.Lock()
	defer saveMu.Unlock()

	current := opQueue.filterSaving(ops)
	if len(current) == 0 {
		return
	}
	defer opQueue.saved(current)
	if err := s.BatchSave(current); err != nil {
		log.Warnln("[SmartStore] Failed to save [%d] operations: %v", len(current), err)
		return
	}
	log.Debugln("[SmartStore] Queue datas saved, operations: [%d]", len(current))
}

func (s *Store) ClearFloodRecordsByGroup(group, config string) {
	opQueue.remove(func(op StoreOperation) bool {
		if op.Group == group && op.Config == config {
			switch op.Type {
			case OpSaveStats, OpSaveHostFailures, OpSaveNodeState:
				return true
			}
		}
		return false
	})

	blockedNodesCache.Delete(FormatDBKey(config, group))
	hostStatusCache.RemoveByKeyPrefix(FormatDBKey(KeyTypeHostFailures, config, group) + "/")
}

func removeNodesFromQueue(group, config string, nodes []string) {
	nodeSet := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		nodeSet[n] = struct{}{}
	}
	opQueue.remove(func(op StoreOperation) bool {
		if op.Group == group && op.Config == config {
			_, found := nodeSet[op.Node]
			return found
		}
		return false
	})
}

func (s *Store) FlushByLevel(level string, config string, group string) error {
	if level == "" {
		return errors.New("flush level cannot be empty")
	}

	var (
		remove   func()
		prefixes []string
	)
	switch level {
	case "all":
		remove = opQueue.reset
		prefixes = []string{"smart"}
	case "config":
		remove = func() {
			opQueue.remove(func(op StoreOperation) bool { return op.Config == config })
		}
		prefixes = []string{
			FormatDBKey(KeyTypeStats, config),
			FormatDBKey(KeyTypeNode, config),
			FormatDBKey(KeyTypeRanking, config),
			FormatDBKey(KeyTypePrefetch, config),
			FormatDBKey(KeyTypeHostFailures, config),
		}
	case "group":
		remove = func() {
			opQueue.remove(func(op StoreOperation) bool { return op.Group == group && op.Config == config })
		}
		prefixes = []string{
			FormatDBKey(KeyTypeStats, config, group),
			FormatDBKey(KeyTypeNode, config, group),
			FormatDBKey(KeyTypeRanking, config, group),
			FormatDBKey(KeyTypePrefetch, config, group),
			FormatDBKey(KeyTypeHostFailures, config, group),
		}
	default:
		return errors.New("unknown flush level: " + level)
	}

	saveMu.Lock()
	remove()
	err := s.DBBatchDeletePrefix(prefixes)
	saveMu.Unlock()

	// clearCache calls FlushQueue, so it runs after releasing saveMu.
	s.clearCache(level, config, group)
	return err
}

func (s *Store) FlushAll() error {
	log.Debugln("[SmartStore] Starting FlushAll, current queue length: %d", opQueue.size())
	err := s.FlushByLevel("all", "", "")
	if err == nil {
		log.Debugln("[SmartStore] All Smart data cleared")
	}
	return err
}

func (s *Store) FlushByConfig(config string) error {
	err := s.FlushByLevel("config", config, "")
	if err == nil {
		log.Debugln("[SmartStore] All data for config [%s] cleared", config)
	}
	return err
}

func (s *Store) FlushByGroup(group, config string) error {
	err := s.FlushByLevel("group", config, group)
	if err == nil {
		log.Debugln("[SmartStore] All data for group [%s] config [%s] cleared", group, config)
	}
	return err
}

func nodeStateLock(group, config, node string) *sync.Mutex {
	index := crc32.ChecksumIEEE([]byte(group+"\x00"+config+"\x00"+node)) % uint32(len(nodeStateLocks))
	return &nodeStateLocks[index]
}

// NodeStateBytes reads a node's queued write first, so an unflushed state stays visible;
// the key is read exactly: a group scan samples and may miss the node in a big group.
func (s *Store) NodeStateBytes(group, config, node string) ([]byte, bool) {
	if node == "" {
		return nil, false
	}
	key := FormatDBKey(KeyTypeNode, config, group, node)
	if op, found := opQueue.get(key); found {
		if op.Type == OpDeleteData {
			return nil, false
		}
		return op.Data, true
	}
	data, err := s.DBViewGetItem(key)
	if err != nil {
		return nil, false
	}
	return data, true
}

// UpdateNodeState merges one node's state under its per-node lock, reading queued writes.
func (s *Store) UpdateNodeState(group, config, node string, update func(*NodeState)) {
	if node == "" {
		return
	}

	mu := nodeStateLock(group, config, node)
	mu.Lock()
	defer mu.Unlock()

	var state NodeState
	if raw, ok := s.NodeStateBytes(group, config, node); ok {
		_ = json.Unmarshal(raw, &state)
	}
	state.Name = node
	update(&state)
	data, err := json.Marshal(&state)
	if err != nil {
		return
	}
	s.AppendToGlobalQueue(StoreOperation{
		Type:   OpSaveNodeState,
		Group:  group,
		Config: config,
		Node:   node,
		Data:   data,
	})
}

func (s *Store) GetNodeStates(group, config string) (map[string][]byte, error) {
	pathPrefix := FormatDBKey(KeyTypeNode, config, group)
	result := make(map[string][]byte)

	rawResult, err := s.GetSubBytesByPath(pathPrefix)
	if err != nil {
		return nil, err
	}

	for fullPath, data := range rawResult {
		nodeName := keyLeaf(fullPath)
		result[nodeName] = data
	}

	return result, nil
}

func (s *Store) BatchSave(operations []StoreOperation) error {
	if len(operations) == 0 {
		return nil
	}
	if db == nil {
		return errors.New("DB Cache file load failed")
	}

	type writeEntry struct {
		key  string
		data []byte
	}

	var deleteKeys []string
	deleteKeyIdx := make(map[string]int)

	writeIndex := make(map[string]int, len(operations))
	entries := make([]writeEntry, 0, len(operations))

	for i := range operations {
		key := operations[i].opKey()
		if key == "" {
			continue
		}

		if operations[i].Type == OpDeleteData {
			deleteKeyIdx[key] = len(deleteKeys)
			deleteKeys = append(deleteKeys, key)
			if idx, ok := writeIndex[key]; ok {
				entries[idx].data = nil
				delete(writeIndex, key)
			}
			continue
		}

		if didx, ok := deleteKeyIdx[key]; ok {
			deleteKeys[didx] = ""
			delete(deleteKeyIdx, key)
		}

		if idx, ok := writeIndex[key]; ok {
			entries[idx].data = operations[i].Data
			continue
		}
		writeIndex[key] = len(entries)
		entries = append(entries, writeEntry{key: key, data: operations[i].Data})
	}

	n := 0
	for _, e := range entries {
		if e.data != nil {
			entries[n] = e
			n++
		}
	}
	entries = entries[:n]

	m := 0
	for _, k := range deleteKeys {
		if k != "" {
			deleteKeys[m] = k
			m++
		}
	}
	deleteKeys = deleteKeys[:m]

	if len(entries) == 0 && len(deleteKeys) == 0 {
		return nil
	}

	err := db.Batch(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketSmartStats)
		if bucket == nil {
			var err error
			bucket, err = tx.CreateBucketIfNotExists(bucketSmartStats)
			if err != nil {
				return err
			}
		}

		for _, key := range deleteKeys {
			if err := bucket.Delete([]byte(key)); err != nil {
				return err
			}
		}

		for _, entry := range entries {
			if err := bucket.Put([]byte(entry.key), entry.data); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return err
	}

	// a cached view taken before this batch would answer with the values it replaced once
	// the batch leaves the queue
	for _, entry := range entries {
		dropViewsOf(entry.key)
	}
	for _, key := range deleteKeys {
		dropViewsOf(key)
	}
	return nil
}

// dropViewsOf removes the cached group and config views a key belongs to:
// smart/<type>/<config> and smart/<type>/<config>/<group>.
func dropViewsOf(key string) {
	parts := 0
	for i := 0; i < len(key); i++ {
		if key[i] != '/' {
			continue
		}
		parts++
		if parts == 3 || parts == 4 {
			dbResultCache.Delete(key[:i])
		}
	}
}

func (s *Store) FlushQueue(force bool) {
	if ops := opQueue.drain(force); len(ops) > 0 {
		s.saveBatch(ops)
	}
}

// cacheView stores a scanned view unless it is too big to hold in memory.
func cacheView(key string, view map[string][]byte) {
	total := 0
	for k, v := range view {
		total += len(k) + len(v)
	}
	if total > maxCachedViewBytes {
		return
	}
	dbResultCache.Set(key, view)
}

func mergeIntoByPrefix(from, into map[string][]byte, queryPrefix string, deleted map[string]struct{}) {
	for k, v := range from {
		if !underPrefix(k, queryPrefix) {
			continue
		}
		if _, gone := deleted[k]; gone {
			continue
		}
		if _, exists := into[k]; !exists {
			into[k] = v
		}
	}
}

// GetSubBytesByPath merges what the write queue, the view cache and the DB hold for a
// prefix; the queue wins, and a key it deletes stays deleted whatever the other two hold.
// A stale cached view is returned at once and refreshed in the background.
func (s *Store) GetSubBytesByPath(prefix string) (map[string][]byte, error) {
	result := make(map[string][]byte)

	globalCacheParams.mutex.RLock()
	maxTargets := globalCacheParams.MaxTargets
	globalCacheParams.mutex.RUnlock()

	configMaxTargets := maxTargets / 2

	depth := strings.Count(prefix, "/") + 1
	if depth < 3 || !strings.HasPrefix(prefix, "smart/") {
		return result, nil
	}
	if depth <= 4 && maxTargets > 1 {
		configMaxTargets = maxTargets * 2
	}
	keyType, rest, _ := strings.Cut(prefix[len("smart/"):], "/")
	config, rest, _ := strings.Cut(rest, "/")

	var deleted map[string]struct{}
	for _, op := range opQueue.snapshotPrefix(prefix) {
		key := op.opKey()
		if key == "" {
			continue
		}
		if op.Type == OpDeleteData {
			delete(result, key)
			if deleted == nil {
				deleted = make(map[string]struct{})
			}
			deleted[key] = struct{}{}
			continue
		}
		delete(deleted, key)
		result[key] = op.Data
	}
	merge := func(rows map[string][]byte) {
		mergeIntoByPrefix(rows, result, prefix, deleted)
	}

	maxResults := -1
	if configMaxTargets > 1 {
		maxResults = configMaxTargets
	}

	// A narrow read answers from its own key or its own subtree: one exact lookup is cheaper
	// than sweeping a whole group view, and it keeps group sized views out of the cache.
	leaf := false
	switch keyType {
	case KeyTypeNode, KeyTypePrefetch, KeyTypeHostFailures:
		leaf = depth == 5
	case KeyTypeRanking:
		leaf = depth == 4
	case KeyTypeStats:
		leaf = depth == 6
	}
	if leaf {
		_, queued := result[prefix]
		_, gone := deleted[prefix]
		if !queued && !gone {
			if data, err := s.DBViewGetItem(prefix); err == nil {
				result[prefix] = data
			}
		}
		return result, nil
	}
	if keyType == KeyTypeStats && depth == 5 {
		if rows, _, err := s.scanPrefix(prefix, maxResults); err == nil {
			merge(rows)
		}
		return result, nil
	}

	// What is left are whole groups (depth 4) and whole configs (depth 3). Only a complete
	// scan is cached: a sample would hide the records it left out from every later read.
	if depth == 4 && config != "" && rest != "" && maxResults > 0 {
		if cached, expireTime, ok := dbResultCache.GetWithExpire(prefix); ok {
			merge(cached)
			if expireTime.Before(time.Now()) {
				s.refreshView(prefix, maxResults)
			}
			return result, nil
		}
		if rows, truncated, err := s.scanPrefix(prefix, maxResults); err == nil {
			if !truncated {
				cacheView(prefix, rows)
			}
			merge(rows)
		}
		return result, nil
	}

	cacheable := maxResults > 0 && keyType != KeyTypeStats && keyType != KeyTypeHostFailures
	if cached, expireTime, ok := dbResultCache.GetWithExpire(prefix); ok && maxResults > 0 {
		merge(cached)
		if cacheable && expireTime.Before(time.Now()) {
			s.refreshView(prefix, maxResults)
		}
		return result, nil
	}
	rows, truncated, err := s.scanPrefix(prefix, maxResults)
	if err != nil {
		return result, nil
	}
	if cacheable && !truncated {
		cacheView(prefix, rows)
	}
	merge(rows)
	return result, nil
}

// refreshView rescans a stale cached view in the background, once at a time per view.
func (s *Store) refreshView(prefix string, maxResults int) {
	if _, loading := dbResultRefreshFlags.LoadOrStore(prefix, true); loading {
		return
	}
	go func() {
		defer dbResultRefreshFlags.Delete(prefix)
		if rows, truncated, err := s.scanPrefix(prefix, maxResults); err == nil && !truncated {
			cacheView(prefix, rows)
		} else {
			dbResultCache.Delete(prefix)
		}
	}()
}

func (s *Store) DBViewGetItem(key string) ([]byte, error) {
	if db == nil {
		return nil, errors.New("DB Cache file load failed")
	}
	keyBytes := []byte(key)

	var data []byte
	err := db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketSmartStats)
		if bucket == nil {
			return errors.New("bucket not found")
		}

		value := bucket.Get(keyBytes)
		if value == nil {
			return errors.New("item not found")
		}

		data = append(data[:0], value...)
		return nil
	})
	return data, err
}

// DBBatchPutItems writes the records in one transaction: one disk sync for all of them.
func (s *Store) DBBatchPutItems(items map[string][]byte) error {
	if len(items) == 0 {
		return nil
	}
	if db == nil {
		return errors.New("DB Cache file load failed")
	}

	err := db.Batch(func(tx *bbolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(bucketSmartStats)
		if err != nil {
			return err
		}
		for key, value := range items {
			if err := bucket.Put([]byte(key), value); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		for key := range items {
			dropViewsOf(key)
		}
	}
	return err
}

// DBViewPrefixScan answers a prefix holding more records than maxResults with a uniform
// sample of them; a negative maxResults reads them all.
func (s *Store) DBViewPrefixScan(prefix string, maxResults int) (map[string][]byte, error) {
	rows, _, err := s.scanPrefix(prefix, maxResults)
	return rows, err
}

// scanPrefix reads the records under prefix and reports whether it had to sample them.
func (s *Store) scanPrefix(prefix string, maxResults int) (map[string][]byte, bool, error) {
	if db == nil {
		return nil, false, errors.New("DB Cache file load failed")
	}

	resultCap := 0
	if maxResults > 0 && maxResults < initialScanCap {
		resultCap = maxResults
	}
	result := make(map[string][]byte, resultCap)

	if maxResults == 0 {
		return result, false, nil
	}

	type kv struct {
		key string
		val []byte
	}

	var reservoir []kv
	seen := 0

	err := db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketSmartStats)
		if bucket == nil {
			return nil
		}
		cursor := bucket.Cursor()
		prefixBytes := []byte(prefix)

		reservoir = make([]kv, 0, resultCap)
		for k, v := cursor.Seek(prefixBytes); k != nil && bytes.HasPrefix(k, prefixBytes); k, v = cursor.Next() {
			if !underPrefix(k, prefix) {
				continue
			}
			seen++
			if maxResults < 0 || len(reservoir) < maxResults {
				reservoir = append(reservoir, kv{key: string(k), val: bytes.Clone(v)})
				continue
			}
			if j := rand.Intn(seen); j < maxResults {
				reservoir[j] = kv{key: string(k), val: bytes.Clone(v)}
			}
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}

	truncated := maxResults > 0 && seen > maxResults
	if truncated {
		log.Debugln("[SmartStore] Prefix [%s] scan hit the record limit: found [%d] records, kept [%d]...", prefix, seen, maxResults)
	}

	for _, item := range reservoir {
		result[item.key] = item.val
	}

	return result, truncated, nil
}

// DBBatchDeletePrefix deletes every record under the prefixes.
func (s *Store) DBBatchDeletePrefix(prefixes []string) error {
	if db == nil {
		return errors.New("DB Cache file load failed")
	}

	err := db.Batch(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketSmartStats)
		if bucket == nil {
			return nil
		}

		// collected first: a cursor positioned by Delete skips the record after it
		var keys [][]byte
		cursor := bucket.Cursor()
		for _, prefix := range prefixes {
			prefixBytes := []byte(prefix)
			for k, _ := cursor.Seek(prefixBytes); k != nil && bytes.HasPrefix(k, prefixBytes); k, _ = cursor.Next() {
				if underPrefix(k, prefix) {
					keys = append(keys, bytes.Clone(k))
				}
			}
		}
		for _, k := range keys {
			if err := bucket.Delete(k); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		for _, prefix := range prefixes {
			dropViewsOf(prefix + "/")
			dbResultCache.Delete(prefix)
		}
	}
	return err
}
