package digest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ShapeInfo holds the redacted canonical query shape and ESR index metadata.
type ShapeInfo struct {
	Command     string
	Collection  string
	Shape       string
	MaxInLen    int
	EQFields    []string
	SortFields  []SortField
	RangeFields []string
	InFields    []string
	IsWrite     bool
}

var noiseCommandKeys = map[string]bool{
	"$db":                      true,
	"lsid":                     true,
	"$clusterTime":             true,
	"txnNumber":                true,
	"autocommit":               true,
	"readConcern":              true,
	"writeConcern":             true,
	"apiVersion":               true,
	"apiStrict":                true,
	"apiDeprecationErrors":     true,
	"maxTimeMS":                true,
	"cursor":                   true,
	"bypassDocumentValidation": true,
	"$readPreference":          true,
	"allowDiskUse":             true,
	"hint":                     true,
	"comment":                  true,
	"batchSize":                true,
	"singleBatch":              true,
}

var rangeOperators = map[string]bool{
	"$gt": true, "$gte": true, "$lt": true, "$lte": true,
	"$ne": true, "$nin": true, "$regex": true, "$exists": true,
	"$elemMatch": true, "$size": true, "$type": true, "$mod": true,
	"$not": true, "$all": true,
}

// ExtractShape turns a raw MongoDB command object into a deterministic redacted Query Shape.
func ExtractShape(cmdRaw json.RawMessage, fallbackOp, fallbackNS string) ShapeInfo {
	if len(bytes.TrimSpace(cmdRaw)) == 0 {
		cmd := fallbackOp
		if cmd == "" {
			cmd = "other"
		}
		return ShapeInfo{
			Command:    cmd,
			Collection: collectionFromNS(fallbackNS),
			Shape:      cmd + "{}",
			IsWrite:    isWriteVerb(cmd),
		}
	}

	dec := json.NewDecoder(bytes.NewReader(cmdRaw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return ShapeInfo{
			Command:    "other",
			Collection: collectionFromNS(fallbackNS),
			Shape:      "other{}",
		}
	}

	// Legacy system.profile op:"query" wraps filter/sort inside $query/$orderby or passes filter directly.
	if fallbackOp == "query" && obj["find"] == nil && obj["aggregate"] == nil {
		return extractLegacyQueryShape(obj, fallbackNS)
	}

	info := ShapeInfo{}
	switch {
	case asString(obj["find"]) != "":
		info.Command = "find"
		info.Collection = asString(obj["find"])
		filter := mapOrNil(obj["filter"])
		if filter == nil {
			filter = mapOrNil(obj["query"])
		}
		sortMap := mapOrNil(obj["sort"])
		projMap := mapOrNil(obj["projection"])
		info.Shape = formatFindShape(filter, sortMap, projMap, &info.MaxInLen)
		classifyFilterAndSort(filter, sortMap, &info)

	case asString(obj["aggregate"]) != "":
		info.Command = "aggregate"
		info.Collection = asString(obj["aggregate"])
		pipeline, _ := obj["pipeline"].([]any)
		info.Shape = formatAggregateShape(pipeline, &info)

	case asString(obj["update"]) != "":
		info.Command = "update"
		info.Collection = asString(obj["update"])
		info.IsWrite = true
		var qMap map[string]any
		if updates, ok := obj["updates"].([]any); ok && len(updates) > 0 {
			if u0, ok := updates[0].(map[string]any); ok {
				qMap = mapOrNil(u0["q"])
			}
		}
		if qMap == nil {
			qMap = mapOrNil(obj["q"])
		}
		if qMap == nil {
			qMap = mapOrNil(obj["query"])
		}
		if qMap != nil {
			info.Shape = "filter=" + normalizeValue(qMap, modeFilter, &info.MaxInLen)
			classifyFilterAndSort(qMap, nil, &info)
		} else if strings.HasSuffix(fallbackNS, ".$cmd") {
			info.Shape = "batch(update:" + info.Collection + ")"
		} else {
			info.Shape = "filter={}"
		}

	case asString(obj["delete"]) != "":
		info.Command = "delete"
		info.Collection = asString(obj["delete"])
		info.IsWrite = true
		var qMap map[string]any
		if deletes, ok := obj["deletes"].([]any); ok && len(deletes) > 0 {
			if d0, ok := deletes[0].(map[string]any); ok {
				qMap = mapOrNil(d0["q"])
			}
		}
		if qMap == nil {
			qMap = mapOrNil(obj["q"])
		}
		if qMap != nil {
			info.Shape = "filter=" + normalizeValue(qMap, modeFilter, &info.MaxInLen)
			classifyFilterAndSort(qMap, nil, &info)
		} else if strings.HasSuffix(fallbackNS, ".$cmd") {
			info.Shape = "batch(delete:" + info.Collection + ")"
		} else {
			info.Shape = "filter={}"
		}

	case asString(obj["findAndModify"]) != "" || asString(obj["findandmodify"]) != "":
		info.Command = "findAndModify"
		info.Collection = asString(obj["findAndModify"])
		if info.Collection == "" {
			info.Collection = asString(obj["findandmodify"])
		}
		info.IsWrite = obj["update"] != nil || obj["remove"] != nil
		qMap := mapOrNil(obj["query"])
		sortMap := mapOrNil(obj["sort"])
		info.Shape = formatFindShape(qMap, sortMap, nil, &info.MaxInLen)
		classifyFilterAndSort(qMap, sortMap, &info)

	case asString(obj["insert"]) != "":
		info.Command = "insert"
		info.Collection = asString(obj["insert"])
		info.IsWrite = true
		if docs, ok := obj["documents"].([]any); ok {
			info.Shape = fmt.Sprintf("docs=[%d]", len(docs))
		} else {
			info.Shape = "docs=[?]"
		}

	case asString(obj["count"]) != "":
		info.Command = "count"
		info.Collection = asString(obj["count"])
		qMap := mapOrNil(obj["query"])
		info.Shape = "query=" + normalizeValue(qMap, modeFilter, &info.MaxInLen)
		classifyFilterAndSort(qMap, nil, &info)

	case asString(obj["distinct"]) != "":
		info.Command = "distinct"
		info.Collection = asString(obj["distinct"])
		qMap := mapOrNil(obj["query"])
		key := asString(obj["key"])
		if key != "" {
			info.Shape = fmt.Sprintf("key=%s query=%s", key, normalizeValue(qMap, modeFilter, &info.MaxInLen))
		} else {
			info.Shape = "query=" + normalizeValue(qMap, modeFilter, &info.MaxInLen)
		}
		classifyFilterAndSort(qMap, nil, &info)

	case obj["getMore"] != nil:
		info.Command = "getMore"
		info.Collection = asString(obj["collection"])
		if info.Collection == "" {
			info.Collection = collectionFromNS(fallbackNS)
		}
		info.Shape = "cursor=?"

	default:
		// Handle Logv2 per-op update/remove where command holds {q: {...}, u: {...}, multi: ...}
		// as well as system.profile update/remove where query is only the filter document.
		if fallbackOp != "" {
			info.Command = normalizeProfileOp(fallbackOp)
			info.Collection = collectionFromNS(fallbackNS)
			info.IsWrite = isWriteVerb(info.Command)
			if info.IsWrite {
				if qMap := mapOrNil(obj["q"]); qMap != nil {
					info.Shape = "filter=" + normalizeValue(qMap, modeFilter, &info.MaxInLen)
					classifyFilterAndSort(qMap, nil, &info)
					return info
				}
				info.Shape = "filter=" + normalizeValue(obj, modeFilter, &info.MaxInLen)
				classifyFilterAndSort(obj, nil, &info)
				return info
			}
			if (obj["hello"] != nil || obj["isMaster"] != nil || obj["ismaster"] != nil) && obj["maxAwaitTimeMS"] != nil {
				info.Shape = "cmd=hello(topology-await)"
				return info
			}
			info.Shape = "cmd=" + normalizeValue(stripNoise(obj), modeFilter, &info.MaxInLen)
			return info
		}
		info.Command = "other"
		info.Collection = collectionFromNS(fallbackNS)
		info.Shape = normalizeValue(stripNoise(obj), modeFilter, &info.MaxInLen)
	}

	if info.Collection == "" {
		info.Collection = collectionFromNS(fallbackNS)
	}
	return info
}

func extractLegacyQueryShape(obj map[string]any, fallbackNS string) ShapeInfo {
	info := ShapeInfo{
		Command:    "find",
		Collection: collectionFromNS(fallbackNS),
	}
	filter := obj
	var sortMap map[string]any
	if inner := mapOrNil(obj["$query"]); inner != nil {
		filter = inner
		sortMap = mapOrNil(obj["$orderby"])
	} else if inner := mapOrNil(obj["filter"]); inner != nil {
		filter = inner
		sortMap = mapOrNil(obj["sort"])
	}
	info.Shape = formatFindShape(filter, sortMap, nil, &info.MaxInLen)
	classifyFilterAndSort(filter, sortMap, &info)
	return info
}

func formatFindShape(filter, sortMap, projMap map[string]any, maxIn *int) string {
	var parts []string
	if len(filter) > 0 {
		parts = append(parts, "filter="+normalizeValue(filter, modeFilter, maxIn))
	} else {
		parts = append(parts, "filter={}")
	}
	if len(sortMap) > 0 {
		parts = append(parts, "sort="+normalizeValue(sortMap, modeSort, maxIn))
	}
	if len(projMap) > 0 {
		parts = append(parts, "proj="+normalizeValue(projMap, modeProjection, maxIn))
	}
	return strings.Join(parts, " ")
}

func formatAggregateShape(pipeline []any, info *ShapeInfo) string {
	if len(pipeline) == 0 {
		return "pipeline=[]"
	}
	var stages []string
	var leadingMatch map[string]any
	var leadingSort map[string]any
	seenBarrier := false

	// shortcut: inspect up to 12 pipeline stages for shape formatting to keep long pipelines compact.
	limit := len(pipeline)
	if limit > 12 {
		limit = 12
	}
	for i := 0; i < limit; i++ {
		st, ok := pipeline[i].(map[string]any)
		if !ok {
			stages = append(stages, "?")
			continue
		}
		stages = append(stages, normalizeValue(st, modePipelineStage, &info.MaxInLen))

		if !seenBarrier {
			if m := mapOrNil(st["$match"]); m != nil && leadingMatch == nil {
				leadingMatch = m
			} else if s := mapOrNil(st["$sort"]); s != nil && leadingSort == nil {
				leadingSort = s
			} else if st["$group"] != nil || st["$lookup"] != nil || st["$unwind"] != nil || st["$facet"] != nil {
				seenBarrier = true
			}
		}
	}
	if len(pipeline) > limit {
		stages = append(stages, fmt.Sprintf("...(+%d)", len(pipeline)-limit))
	}
	classifyFilterAndSort(leadingMatch, leadingSort, info)
	return "pipeline=[" + strings.Join(stages, " -> ") + "]"
}

type normMode int

const (
	modeFilter normMode = iota
	modeSort
	modeProjection
	modePipelineStage
)

func normalizeValue(v any, mode normMode, maxIn *int) string {
	switch val := v.(type) {
	case nil, bool, string, json.Number, float64, int, int64:
		if mode == modeSort || mode == modeProjection {
			if num, ok := asInt(val); ok {
				return strconv.Itoa(num)
			}
			if b, ok := val.(bool); ok {
				if b {
					return "true"
				}
				return "false"
			}
		}
		return "?"

	case map[string]any:
		if len(val) == 0 {
			return "{}"
		}
		// Collapse MongoDB Extended JSON wrappers ($oid, $date, $numberLong, $uuid, $binary) to '?'.
		if isExtendedJSONWrapper(val) {
			return "?"
		}
		keys := make([]string, 0, len(val))
		for k := range val {
			if noiseCommandKeys[k] {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) == 0 {
			return "{}"
		}
		var b strings.Builder
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(k)
			b.WriteByte(':')
			childMode := mode
			if mode == modePipelineStage {
				switch k {
				case "$sort":
					childMode = modeSort
				case "$project":
					childMode = modeProjection
				default:
					childMode = modeFilter
				}
			}
			if k == "$in" || k == "$nin" {
				if arr, ok := val[k].([]any); ok {
					if maxIn != nil && len(arr) > *maxIn {
						*maxIn = len(arr)
					}
					b.WriteString("[?]")
					continue
				}
			}
			b.WriteString(normalizeValue(val[k], childMode, maxIn))
		}
		b.WriteByte('}')
		return b.String()

	case []any:
		if len(val) == 0 {
			return "[]"
		}
		// shortcut: cap non-$in array shape expansion to 8 items to prevent huge literal arrays bloating shape keys.
		capLen := len(val)
		if capLen > 8 {
			capLen = 8
		}
		var b strings.Builder
		b.WriteByte('[')
		for i := 0; i < capLen; i++ {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(normalizeValue(val[i], mode, maxIn))
		}
		if len(val) > capLen {
			b.WriteString(", ...")
		}
		b.WriteByte(']')
		return b.String()

	default:
		return "?"
	}
}

func isExtendedJSONWrapper(m map[string]any) bool {
	if len(m) == 1 {
		for k := range m {
			switch k {
			case "$oid", "$date", "$numberLong", "$numberInt", "$numberDouble", "$numberDecimal", "$uuid", "$binary", "$regularExpression", "$timestamp":
				return true
			}
		}
	}
	if len(m) == 2 && m["$binary"] != nil {
		return true
	}
	return false
}

func stripNoise(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if !noiseCommandKeys[k] {
			out[k] = v
		}
	}
	return out
}

func classifyFilterAndSort(filter, sortMap map[string]any, info *ShapeInfo) {
	eqSet := make(map[string]bool)
	rangeSet := make(map[string]bool)
	inSet := make(map[string]bool)

	walkFilterESR(filter, eqSet, rangeSet, inSet)

	if len(sortMap) > 0 {
		// Preserve JSON key order if possible by reading sortMap deterministically; map iteration is unordered,
		// so sort keys deterministically unless single-key.
		// shortcut: Go map iteration drops JSON key order for multi-key sorts; sort keys alphabetically for deterministic output.
		keys := make([]string, 0, len(sortMap))
		for k := range sortMap {
			if strings.HasPrefix(k, "$") {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			dir, ok := asInt(sortMap[k])
			if !ok || (dir != 1 && dir != -1) {
				dir = 1
			}
			info.SortFields = append(info.SortFields, SortField{Field: k, Dir: dir})
		}
	}

	for f := range eqSet {
		info.EQFields = append(info.EQFields, f)
	}
	for f := range rangeSet {
		if !eqSet[f] {
			info.RangeFields = append(info.RangeFields, f)
		}
	}
	for f := range inSet {
		info.InFields = append(info.InFields, f)
	}
	sort.Strings(info.EQFields)
	sort.Strings(info.RangeFields)
	sort.Strings(info.InFields)
}

func walkFilterESR(filter map[string]any, eqSet, rangeSet, inSet map[string]bool) {
	if len(filter) == 0 {
		return
	}
	for k, v := range filter {
		if k == "$and" {
			if arr, ok := v.([]any); ok {
				for _, item := range arr {
					if sub, ok := item.(map[string]any); ok {
						walkFilterESR(sub, eqSet, rangeSet, inSet)
					}
				}
			}
			continue
		}
		if strings.HasPrefix(k, "$") {
			continue
		}
		sub, isMap := v.(map[string]any)
		if !isMap || isExtendedJSONWrapper(sub) {
			eqSet[k] = true
			continue
		}
		hasEq := sub["$eq"] != nil
		hasIn := sub["$in"] != nil
		hasRange := false
		for op := range sub {
			if rangeOperators[op] {
				hasRange = true
				break
			}
		}
		switch {
		case hasRange:
			rangeSet[k] = true
		case hasIn:
			inSet[k] = true
		case hasEq:
			eqSet[k] = true
		default:
			rangeSet[k] = true
		}
	}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func mapOrNil(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asInt(v any) (int, bool) {
	switch t := v.(type) {
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return int(i), true
		}
		if f, err := t.Float64(); err == nil {
			return int(f), true
		}
	case float64:
		return int(t), true
	case int:
		return t, true
	case int64:
		return int(t), true
	}
	return 0, false
}

func collectionFromNS(ns string) string {
	if idx := strings.IndexByte(ns, '.'); idx >= 0 && idx+1 < len(ns) {
		return ns[idx+1:]
	}
	return ns
}

func normalizeProfileOp(op string) string {
	switch strings.ToLower(op) {
	case "query":
		return "find"
	case "remove":
		return "delete"
	case "getmore":
		return "getMore"
	default:
		return op
	}
}

func isWriteVerb(cmd string) bool {
	switch cmd {
	case "update", "insert", "delete", "findAndModify":
		return true
	default:
		return false
	}
}
