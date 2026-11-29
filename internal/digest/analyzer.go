package digest

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// shortcut: bounded reservoir P95 per shape (512 samples) to cap memory on 10M+ line logs; upgrade to HDR histogram if sub-ms tail precision is required.
const maxSamplesPerShape = 512

// AnalyzeOptions controls filtering, sorting, and display truncation.
type AnalyzeOptions struct {
	TopN            int
	SortBy          SortBy
	NamespacePrefix string
	MinDurationMs   float64
}

// NamedReader pairs a source display name with an io.Reader.
type NamedReader struct {
	Name   string
	Reader io.Reader
}

// AnalyzeReader runs streaming analysis on a single reader.
func AnalyzeReader(r io.Reader, name string, opts AnalyzeOptions) (*Analysis, error) {
	return AnalyzeReaders([]NamedReader{{Name: name, Reader: r}}, opts)
}

// AnalyzeFiles opens local files (or reads stdin when path == "-") and aggregates all matched slow events.
func AnalyzeFiles(paths []string, stdin io.Reader, opts AnalyzeOptions) (*Analysis, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no input files provided")
	}

	readers := make([]NamedReader, 0, len(paths))
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()

	for _, p := range paths {
		if p == "-" {
			readers = append(readers, NamedReader{Name: "stdin", Reader: stdin})
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", p, err)
		}
		closers = append(closers, f)
		readers = append(readers, NamedReader{Name: p, Reader: f})
	}
	return AnalyzeReaders(readers, opts)
}

// AnalyzeReaders streams multiple readers sequentially into one unified Analysis.
func AnalyzeReaders(inputs []NamedReader, opts AnalyzeOptions) (*Analysis, error) {
	if opts.TopN <= 0 {
		opts.TopN = 20
	}
	if opts.SortBy == "" {
		opts.SortBy = SortCPU
	}

	a := &Analysis{
		Sources: make([]string, 0, len(inputs)),
		SortBy:  opts.SortBy,
	}
	shapeMap := make(map[string]*ShapeStats)
	var rng uint64 = 0x9e3779b97f4a7c15
	parseOpts := ParseOptions{
		NamespacePrefix: opts.NamespacePrefix,
		MinDurationMs:   opts.MinDurationMs,
	}

	formats := make(map[string]bool)
	for _, in := range inputs {
		a.Sources = append(a.Sources, in.Name)
		ps, err := ParseReader(in.Reader, parseOpts, func(ev SlowEvent) {
			if !ev.Timestamp.IsZero() {
				if a.FirstTS.IsZero() || ev.Timestamp.Before(a.FirstTS) {
					a.FirstTS = ev.Timestamp
				}
				if a.LastTS.IsZero() || ev.Timestamp.After(a.LastTS) {
					a.LastTS = ev.Timestamp
				}
			}
			if ev.HasCPU {
				a.HasCPU = true
			}
			a.TotalCount++
			a.TotalCPUMs += ev.CPUMs
			a.TotalDurMs += ev.DurationMs
			a.TotalDocs += ev.DocsExamined
			a.TotalKeys += ev.KeysExamined
			a.TotalReturned += ev.Returned
			a.TotalReadBytes += ev.ReadBytes
			if ev.Collscan {
				a.CollscanCount++
				a.CollscanCPUMs += ev.CPUMs
				a.CollscanDurMs += ev.DurationMs
				a.CollscanDocs += ev.DocsExamined
				a.CollscanRead += ev.ReadBytes
			}
			if ev.Replanned {
				a.ReplannedCount++
			}

			key := ev.Namespace + " " + ev.Command + " " + ev.Shape
			st, ok := shapeMap[key]
			if !ok {
				st = &ShapeStats{
					Key:         key,
					Namespace:   ev.Namespace,
					Command:     ev.Command,
					Collection:  ev.Collection,
					Shape:       ev.Shape,
					EQFields:    ev.EQFields,
					SortFields:  ev.SortFields,
					RangeFields: ev.RangeFields,
					InFields:    ev.InFields,
					IsWrite:     ev.IsWrite,
					durSamples:  make([]float64, 0, 16),
				}
				shapeMap[key] = st
			}

			st.Count++
			st.TotalCPUMs += ev.CPUMs
			st.TotalDurMs += ev.DurationMs
			if ev.DurationMs > st.MaxDurMs {
				st.MaxDurMs = ev.DurationMs
			}
			st.TotalDocs += ev.DocsExamined
			st.TotalKeys += ev.KeysExamined
			st.TotalReturned += ev.Returned
			st.TotalReadBytes += ev.ReadBytes
			st.TotalReadMicros += ev.ReadMicros
			if ev.Collscan {
				st.CollscanCount++
			}
			if ev.Ixscan {
				st.IxscanCount++
			}
			if ev.InMemorySort {
				st.InMemSortCount++
			}
			if ev.Replanned {
				st.ReplannedCount++
			}
			st.FlowControlWaitCount += ev.FlowControlWaitCount
			st.FlowControlWaitMicros += ev.FlowControlWaitMicros
			st.WriteLockCount += ev.WriteLock
			if ev.MaxInLen > st.MaxInLen {
				st.MaxInLen = ev.MaxInLen
			}
			if ev.PlanSummary != "" && (st.PlanSummary == "" || (ev.Collscan && !strings.Contains(st.PlanSummary, "COLLSCAN"))) {
				st.PlanSummary = ev.PlanSummary
			}

			// Bounded deterministic reservoir sampling for P95 latency.
			if len(st.durSamples) < maxSamplesPerShape {
				st.durSamples = append(st.durSamples, ev.DurationMs)
			} else {
				rng = rng*6364136223846793005 + 1442695040888963407
				idx := int(rng % uint64(st.Count))
				if idx < maxSamplesPerShape {
					st.durSamples[idx] = ev.DurationMs
				}
			}
		})
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", in.Name, err)
		}
		a.ParseStats.LinesRead += ps.LinesRead
		a.ParseStats.SlowEntries += ps.SlowEntries
		a.ParseStats.MatchedEntries += ps.MatchedEntries
		a.ParseStats.InvalidJSON += ps.InvalidJSON
		a.ParseStats.OversizedLines += ps.OversizedLines
		if ps.SourceFormat != "" && ps.SourceFormat != "unknown" {
			formats[ps.SourceFormat] = true
		}
	}

	if len(formats) == 1 {
		for k := range formats {
			a.ParseStats.SourceFormat = k
		}
	} else if len(formats) > 1 {
		a.ParseStats.SourceFormat = "mixed (logv2 + system.profile)"
	} else {
		a.ParseStats.SourceFormat = "unknown"
	}

	if !a.FirstTS.IsZero() && !a.LastTS.IsZero() && a.LastTS.After(a.FirstTS) {
		a.WindowHours = a.LastTS.Sub(a.FirstTS).Hours()
	}

	a.EffectiveSortBy = opts.SortBy
	if a.EffectiveSortBy == SortCPU && !a.HasCPU {
		a.EffectiveSortBy = SortDuration
	}

	shapes := make([]ShapeStats, 0, len(shapeMap))
	for _, st := range shapeMap {
		if st.Count > 0 {
			st.AvgDurMs = st.TotalDurMs / float64(st.Count)
		}
		st.P95DurMs = percentile95(st.durSamples)
		st.durSamples = nil
		retDenom := st.TotalReturned
		if retDenom < 1 {
			retDenom = 1
		}
		st.ScanReturnRatio = float64(st.TotalDocs) / float64(retDenom)
		st.KeyReturnRatio = float64(st.TotalKeys) / float64(retDenom)
		shapes = append(shapes, *st)
	}

	sortShapes(shapes, a.EffectiveSortBy)
	a.AllShapes = shapes
	if len(shapes) > opts.TopN {
		a.TopShapes = shapes[:opts.TopN]
	} else {
		a.TopShapes = shapes
	}
	a.Findings = EvaluateRules(a)
	return a, nil
}

func percentile95(samples []float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	cp := make([]float64, len(samples))
	copy(cp, samples)
	sort.Float64s(cp)
	idx := int(float64(len(cp)-1) * 0.95)
	if idx < 0 {
		idx = 0
	}
	return cp[idx]
}

func sortShapes(shapes []ShapeStats, by SortBy) {
	sort.Slice(shapes, func(i, j int) bool {
		a, b := shapes[i], shapes[j]
		switch by {
		case SortDuration:
			if a.TotalDurMs != b.TotalDurMs {
				return a.TotalDurMs > b.TotalDurMs
			}
		case SortDocs:
			if a.TotalDocs != b.TotalDocs {
				return a.TotalDocs > b.TotalDocs
			}
		case SortRead:
			if a.TotalReadBytes != b.TotalReadBytes {
				return a.TotalReadBytes > b.TotalReadBytes
			}
		case SortCount:
			if a.Count != b.Count {
				return a.Count > b.Count
			}
		default: // SortCPU
			if a.TotalCPUMs != b.TotalCPUMs {
				return a.TotalCPUMs > b.TotalCPUMs
			}
		}
		if a.TotalDurMs != b.TotalDurMs {
			return a.TotalDurMs > b.TotalDurMs
		}
		return a.Key < b.Key
	})
}
