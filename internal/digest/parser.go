package digest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	readBufSize      = 1 << 20  // 1 MiB stream buffer
	maxLineSizeBytes = 16 << 20 // 16 MiB soft cap per line to prevent OOM on pathological blobs
)

// ParseOptions filters events during streaming.
type ParseOptions struct {
	NamespacePrefix string
	MinDurationMs   float64
}

// FlexInt64 decodes plain JSON numbers, numeric strings, and MongoDB Extended JSON wrappers.
type FlexInt64 int64

func (f *FlexInt64) UnmarshalJSON(data []byte) error {
	v, err := parseFlexFloat(data)
	if err != nil {
		return err
	}
	*f = FlexInt64(v)
	return nil
}

// FlexFloat64 decodes plain JSON floats, numeric strings, and MongoDB Extended JSON wrappers.
type FlexFloat64 float64

func (f *FlexFloat64) UnmarshalJSON(data []byte) error {
	v, err := parseFlexFloat(data)
	if err != nil {
		return err
	}
	*f = FlexFloat64(v)
	return nil
}

func parseFlexFloat(data []byte) (float64, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return 0, nil
	}
	if data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return 0, err
		}
		if s == "" {
			return 0, nil
		}
		return strconv.ParseFloat(s, 64)
	}
	if data[0] == '{' {
		var ext struct {
			NumberLong    FlexFloat64 `json:"$numberLong"`
			NumberInt     FlexFloat64 `json:"$numberInt"`
			NumberDouble  FlexFloat64 `json:"$numberDouble"`
			NumberDecimal FlexFloat64 `json:"$numberDecimal"`
		}
		if err := json.Unmarshal(data, &ext); err != nil {
			return 0, err
		}
		switch {
		case ext.NumberLong != 0:
			return float64(ext.NumberLong), nil
		case ext.NumberInt != 0:
			return float64(ext.NumberInt), nil
		case ext.NumberDouble != 0:
			return float64(ext.NumberDouble), nil
		default:
			return float64(ext.NumberDecimal), nil
		}
	}
	return strconv.ParseFloat(string(data), 64)
}

// FlexTime decodes ISO-8601 strings, Extended JSON $date wrappers, and epoch ms numbers.
type FlexTime struct {
	Time time.Time
}

func (ft *FlexTime) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil
	}
	if data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		if t, ok := parseTimeString(s); ok {
			ft.Time = t
		}
		return nil
	}
	if data[0] == '{' {
		var wrapper struct {
			Date json.RawMessage `json:"$date"`
		}
		if err := json.Unmarshal(data, &wrapper); err != nil {
			return err
		}
		if len(wrapper.Date) > 0 {
			var sub FlexTime
			if err := sub.UnmarshalJSON(wrapper.Date); err == nil {
				ft.Time = sub.Time
			}
		}
		return nil
	}
	if ms, err := strconv.ParseInt(string(data), 10, 64); err == nil && ms > 0 {
		ft.Time = time.UnixMilli(ms).UTC()
	}
	return nil
}

func parseTimeString(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000-0700",
		"2006-01-02T15:04:05-0700",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

type rawLogLine struct {
	// MongoDB 4.4–8.0+ Logv2 fields
	T    FlexTime    `json:"t"`
	Msg  string      `json:"msg"`
	Attr rawLogv2Attr `json:"attr"`

	// system.profile JSONL fields
	Op                 string          `json:"op"`
	Ns                 string          `json:"ns"`
	Millis             FlexFloat64     `json:"millis"`
	Ts                 FlexTime        `json:"ts"`
	Command            json.RawMessage `json:"command"`
	Query              json.RawMessage `json:"query"`
	OriginatingCommand json.RawMessage `json:"originatingCommand"`
	PlanSummary        string          `json:"planSummary"`
	DocsExamined       FlexInt64       `json:"docsExamined"`
	KeysExamined       FlexInt64       `json:"keysExamined"`
	Nreturned          FlexInt64       `json:"nreturned"`
	Ninserted          FlexInt64       `json:"ninserted"`
	HasSortStage       bool            `json:"hasSortStage"`
	Replanned          bool            `json:"replanned"`
	FlowControl        *rawFlowControl `json:"flowControl"`
	Locks              *rawLocks       `json:"locks"`
	Storage            *rawStorage     `json:"storage"`
}

type rawLogv2Attr struct {
	Type               string          `json:"type"`
	Ns                 string          `json:"ns"`
	Command            json.RawMessage `json:"command"`
	OriginatingCommand json.RawMessage `json:"originatingCommand"`
	PlanSummary        string          `json:"planSummary"`
	DurationMillis     FlexFloat64     `json:"durationMillis"`
	CPUNanos           *FlexFloat64    `json:"cpuNanos"`
	DocsExamined       FlexInt64       `json:"docsExamined"`
	KeysExamined       FlexInt64       `json:"keysExamined"`
	Nreturned          FlexInt64       `json:"nreturned"`
	Ninserted          FlexInt64       `json:"ninserted"`
	HasSortStage       bool            `json:"hasSortStage"`
	Replanned          bool            `json:"replanned"`
	Storage            *rawStorage     `json:"storage"`
	FlowControl        *rawFlowControl `json:"flowControl"`
	Locks              *rawLocks       `json:"locks"`
}

type rawStorage struct {
	Data struct {
		BytesRead         FlexInt64 `json:"bytesRead"`
		TimeReadingMicros FlexInt64 `json:"timeReadingMicros"`
	} `json:"data"`
}

type rawFlowControl struct {
	AcquireCount        FlexInt64 `json:"acquireCount"`
	AcquireWaitCount    FlexInt64 `json:"acquireWaitCount"`
	TimeAcquiringMicros FlexInt64 `json:"timeAcquiringMicros"`
}

type rawLocks struct {
	Collection struct {
		AcquireCount struct {
			W      FlexInt64 `json:"w"`
			WUpper FlexInt64 `json:"W"`
		} `json:"acquireCount"`
	} `json:"Collection"`
}

// ParseReader streams MongoDB Logv2 or system.profile JSONL (plain or gzip) without loading the file into memory.
func ParseReader(r io.Reader, opts ParseOptions, onEvent func(SlowEvent)) (ParseStats, error) {
	var stats ParseStats
	br := bufio.NewReaderSize(r, readBufSize)

	// Transparently unwrap gzip streams via magic bytes (0x1f 0x8b) for both files and stdin.
	if magic, err := br.Peek(2); err == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return stats, err
		}
		defer gz.Close()
		br = bufio.NewReaderSize(gz, readBufSize)
	}

	seenLogv2 := false
	seenProfile := false

	for {
		line, oversized, err := readStreamLine(br, maxLineSizeBytes)
		if oversized {
			stats.LinesRead++
			stats.OversizedLines++
			if err == io.EOF {
				break
			}
			continue
		}
		if len(line) > 0 {
			stats.LinesRead++
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 && trimmed[0] == '{' && likelySlowLine(trimmed) {
				var raw rawLogLine
				if jerr := json.Unmarshal(trimmed, &raw); jerr != nil {
					stats.InvalidJSON++
				} else if ev, format, ok := decodeSlowEvent(&raw); ok {
					stats.SlowEntries++
					switch format {
					case "logv2":
						seenLogv2 = true
					case "system.profile":
						seenProfile = true
					}
					if matchOptions(ev, opts) {
						stats.MatchedEntries++
						onEvent(ev)
					}
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return stats, err
		}
	}

	switch {
	case seenLogv2 && seenProfile:
		stats.SourceFormat = "mixed (logv2 + system.profile)"
	case seenLogv2:
		stats.SourceFormat = "mongod/mongos JSON (Logv2)"
	case seenProfile:
		stats.SourceFormat = "system.profile JSONL"
	default:
		stats.SourceFormat = "unknown"
	}
	return stats, nil
}

func likelySlowLine(line []byte) bool {
	if bytes.Contains(line, []byte("Slow query")) {
		return true
	}
	return bytes.Contains(line, []byte(`"millis"`)) && bytes.Contains(line, []byte(`"op"`))
}

func decodeSlowEvent(raw *rawLogLine) (SlowEvent, string, bool) {
	if raw.Msg == "Slow query" {
		attr := &raw.Attr
		cmdRaw := attr.Command
		if len(bytes.TrimSpace(attr.OriginatingCommand)) > 0 {
			cmdRaw = attr.OriginatingCommand
		}
		si := ExtractShape(cmdRaw, attr.Type, attr.Ns)
		ev := SlowEvent{
			Timestamp:    raw.T.Time,
			Namespace:    attr.Ns,
			Command:      si.Command,
			Collection:   si.Collection,
			Shape:        si.Shape,
			PlanSummary:  attr.PlanSummary,
			DurationMs:   float64(attr.DurationMillis),
			DocsExamined: int64(attr.DocsExamined),
			KeysExamined: int64(attr.KeysExamined),
			Returned:     maxInt64(int64(attr.Nreturned), int64(attr.Ninserted)),
			InMemorySort: attr.HasSortStage || hasSortStageInPlan(attr.PlanSummary),
			Replanned:    attr.Replanned,
			MaxInLen:     si.MaxInLen,
			EQFields:     si.EQFields,
			SortFields:   si.SortFields,
			RangeFields:  si.RangeFields,
			InFields:     si.InFields,
			IsWrite:      si.IsWrite,
		}
		if attr.CPUNanos != nil {
			ev.CPUMs = float64(*attr.CPUNanos) / 1e6
			ev.HasCPU = true
		}
		if attr.Storage != nil {
			ev.ReadBytes = int64(attr.Storage.Data.BytesRead)
			ev.ReadMicros = int64(attr.Storage.Data.TimeReadingMicros)
		}
		ev.FlowControlWaitCount, ev.FlowControlWaitMicros = extractFlowControlWait(attr.FlowControl)
		if attr.Locks != nil {
			ev.WriteLock = int64(attr.Locks.Collection.AcquireCount.W) + int64(attr.Locks.Collection.AcquireCount.WUpper)
		}
		applyPlanFlags(&ev)
		return ev, "logv2", true
	}

	if raw.Op != "" && raw.Ns != "" {
		cmdRaw := raw.Command
		if len(bytes.TrimSpace(raw.OriginatingCommand)) > 0 {
			cmdRaw = raw.OriginatingCommand
		} else if len(bytes.TrimSpace(cmdRaw)) == 0 {
			cmdRaw = raw.Query
		}
		si := ExtractShape(cmdRaw, raw.Op, raw.Ns)
		ev := SlowEvent{
			Timestamp:    raw.Ts.Time,
			Namespace:    raw.Ns,
			Command:      si.Command,
			Collection:   si.Collection,
			Shape:        si.Shape,
			PlanSummary:  raw.PlanSummary,
			DurationMs:   float64(raw.Millis),
			DocsExamined: int64(raw.DocsExamined),
			KeysExamined: int64(raw.KeysExamined),
			Returned:     maxInt64(int64(raw.Nreturned), int64(raw.Ninserted)),
			InMemorySort: raw.HasSortStage || hasSortStageInPlan(raw.PlanSummary),
			Replanned:    raw.Replanned,
			MaxInLen:     si.MaxInLen,
			EQFields:     si.EQFields,
			SortFields:   si.SortFields,
			RangeFields:  si.RangeFields,
			InFields:     si.InFields,
			IsWrite:      si.IsWrite,
		}
		if raw.Storage != nil {
			ev.ReadBytes = int64(raw.Storage.Data.BytesRead)
			ev.ReadMicros = int64(raw.Storage.Data.TimeReadingMicros)
		}
		ev.FlowControlWaitCount, ev.FlowControlWaitMicros = extractFlowControlWait(raw.FlowControl)
		if raw.Locks != nil {
			ev.WriteLock = int64(raw.Locks.Collection.AcquireCount.W) + int64(raw.Locks.Collection.AcquireCount.WUpper)
		}
		applyPlanFlags(&ev)
		return ev, "system.profile", true
	}

	return SlowEvent{}, "", false
}

func extractFlowControlWait(fc *rawFlowControl) (int64, int64) {
	if fc == nil {
		return 0, 0
	}
	wc := int64(fc.AcquireWaitCount)
	wm := int64(fc.TimeAcquiringMicros)
	if wc == 0 && wm > 0 {
		wc = 1
	}
	return wc, wm
}

func applyPlanFlags(ev *SlowEvent) {
	ps := ev.PlanSummary
	ev.Collscan = strings.Contains(ps, "COLLSCAN")
	ev.Ixscan = strings.Contains(ps, "IXSCAN")
}

func hasSortStageInPlan(ps string) bool {
	if ps == "SORT" {
		return true
	}
	return strings.Contains(ps, ", SORT") || strings.Contains(ps, "SORT ")
}

func matchOptions(ev SlowEvent, opts ParseOptions) bool {
	if opts.NamespacePrefix != "" && !strings.HasPrefix(ev.Namespace, opts.NamespacePrefix) {
		return false
	}
	if opts.MinDurationMs > 0 && ev.DurationMs < opts.MinDurationMs {
		return false
	}
	return true
}

func readStreamLine(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	frag, err := br.ReadSlice('\n')
	if err != bufio.ErrBufferFull {
		return frag, false, err
	}

	var buf []byte
	buf = append(buf, frag...)
	for err == bufio.ErrBufferFull {
		frag, err = br.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			// Drain remainder of the oversized line without allocating.
			for err == bufio.ErrBufferFull {
				_, err = br.ReadSlice('\n')
			}
			return nil, true, err
		}
		buf = append(buf, frag...)
	}
	return buf, false, err
}

func maxInt64(a, b int64) int64 {
	if a >= b {
		return a
	}
	return b
}
