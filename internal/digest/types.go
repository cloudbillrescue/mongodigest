package digest

import "time"

// RiskLevel represents the operational safety tier of a diagnostic recommendation.
type RiskLevel string

const (
	RiskSafe            RiskLevel = "SAFE"
	RiskNeedsValidation RiskLevel = "NEEDS VALIDATION"
	RiskHigh            RiskLevel = "HIGH RISK"
)

// SortBy selects the ranking metric for aggregated query shapes.
type SortBy string

const (
	SortCPU      SortBy = "cpu"
	SortDuration SortBy = "duration"
	SortDocs     SortBy = "docs"
	SortRead     SortBy = "read"
	SortCount    SortBy = "count"
)

// SortField captures a sort key and direction (1 or -1) for ESR index derivation.
type SortField struct {
	Field string `json:"field"`
	Dir   int    `json:"dir"`
}

// SlowEvent is the normalized internal representation of one slow log or system.profile entry.
type SlowEvent struct {
	Timestamp    time.Time
	Namespace    string
	Command      string
	Collection   string
	Shape        string
	PlanSummary  string
	DurationMs   float64
	CPUMs        float64
	HasCPU       bool
	DocsExamined int64
	KeysExamined int64
	Returned     int64
	ReadBytes    int64
	ReadMicros   int64
	Collscan     bool
	Ixscan       bool
	InMemorySort          bool
	Replanned             bool
	FlowControlWaitCount  int64
	FlowControlWaitMicros int64
	WriteLock             int64
	MaxInLen     int
	EQFields     []string
	SortFields   []SortField
	RangeFields  []string
	InFields     []string
	IsWrite      bool
}

// ParseStats tracks line-level parser health across a run.
type ParseStats struct {
	LinesRead       int64  `json:"linesRead"`
	SlowEntries     int64  `json:"slowEntries"`
	MatchedEntries  int64  `json:"matchedEntries"`
	InvalidJSON     int64  `json:"invalidJson"`
	OversizedLines  int64  `json:"oversizedLines"`
	SourceFormat    string `json:"sourceFormat"`
}

// ShapeStats holds aggregated metrics for one canonical (Namespace, Command, Shape).
type ShapeStats struct {
	Key              string      `json:"key"`
	Namespace        string      `json:"namespace"`
	Command          string      `json:"command"`
	Collection       string      `json:"collection,omitempty"`
	Shape            string      `json:"shape"`
	Count            int64       `json:"count"`
	TotalCPUMs       float64     `json:"totalCpuMs"`
	TotalDurMs       float64     `json:"totalDurMs"`
	AvgDurMs         float64     `json:"avgDurMs"`
	P95DurMs         float64     `json:"p95DurMs"`
	MaxDurMs         float64     `json:"maxDurMs"`
	TotalDocs        int64       `json:"totalDocsExamined"`
	TotalKeys        int64       `json:"totalKeysExamined"`
	TotalReturned    int64       `json:"totalReturned"`
	ScanReturnRatio  float64     `json:"scanReturnRatio"`
	KeyReturnRatio   float64     `json:"keyReturnRatio"`
	TotalReadBytes   int64       `json:"totalReadBytes"`
	TotalReadMicros  int64       `json:"totalReadMicros"`
	CollscanCount    int64       `json:"collscanCount"`
	IxscanCount      int64       `json:"ixscanCount"`
	InMemSortCount        int64       `json:"inMemorySortCount"`
	ReplannedCount        int64       `json:"replannedCount"`
	FlowControlWaitCount  int64       `json:"flowControlWaitCount"`
	FlowControlWaitMicros int64       `json:"flowControlWaitMicros"`
	WriteLockCount        int64       `json:"writeLockCount"`
	MaxInLen         int         `json:"maxInLen"`
	PlanSummary      string      `json:"planSummary"`
	EQFields         []string    `json:"eqFields,omitempty"`
	SortFields       []SortField `json:"sortFields,omitempty"`
	RangeFields      []string    `json:"rangeFields,omitempty"`
	InFields         []string    `json:"inFields,omitempty"`
	IsWrite          bool        `json:"isWrite"`

	durSamples []float64
}

// Finding represents one actionable DBA diagnostic insight.
type Finding struct {
	RuleID         string    `json:"ruleId"`
	Title          string    `json:"title"`
	Risk           RiskLevel `json:"risk"`
	Namespace      string    `json:"namespace"`
	ShapeKey       string    `json:"shapeKey"`
	ImpactSummary  string    `json:"impactSummary"`
	Detail         string    `json:"detail"`
	CandidateIndex string    `json:"candidateIndex,omitempty"`
	ValidationNote string    `json:"validationNote"`
	CPUMs          float64   `json:"cpuMs"`
	DurMs          float64   `json:"durMs"`
	ReadBytes      int64     `json:"readBytes"`
	DocsExamined   int64     `json:"docsExamined"`
}

// Analysis is the complete redacted diagnostic output for one or more log inputs.
type Analysis struct {
	Sources         []string     `json:"sources"`
	ParseStats      ParseStats   `json:"parseStats"`
	FirstTS         time.Time    `json:"firstTimestamp"`
	LastTS          time.Time    `json:"lastTimestamp"`
	WindowHours     float64      `json:"windowHours"`
	HasCPU          bool         `json:"hasCpu"`
	SortBy          SortBy       `json:"sortBy"`
	EffectiveSortBy SortBy       `json:"effectiveSortBy"`
	TotalCount      int64        `json:"totalCount"`
	TotalCPUMs      float64      `json:"totalCpuMs"`
	TotalDurMs      float64      `json:"totalDurMs"`
	TotalDocs       int64        `json:"totalDocsExamined"`
	TotalKeys       int64        `json:"totalKeysExamined"`
	TotalReturned   int64        `json:"totalReturned"`
	TotalReadBytes  int64        `json:"totalReadBytes"`
	CollscanCount   int64        `json:"collscanCount"`
	CollscanCPUMs   float64      `json:"collscanCpuMs"`
	CollscanDurMs   float64      `json:"collscanDurMs"`
	CollscanDocs    int64        `json:"collscanDocsExamined"`
	CollscanRead    int64        `json:"collscanReadBytes"`
	ReplannedCount  int64        `json:"replannedCount"`
	AllShapes       []ShapeStats `json:"-"`
	TopShapes       []ShapeStats `json:"topShapes"`
	Findings        []Finding    `json:"findings"`
}

// DiffMetrics captures before vs after totals and hourly-normalized rates.
type DiffMetrics struct {
	Label      string  `json:"label"`
	Before     float64 `json:"before"`
	After      float64 `json:"after"`
	Delta      float64 `json:"delta"`
	PctChange  float64 `json:"pctChange"`
	BeforeRate float64 `json:"beforePerHour"`
	AfterRate  float64 `json:"afterPerHour"`
	RateDelta  float64 `json:"rateDeltaPerHour"`
	RatePct    float64 `json:"ratePctChange"`
	Unit       string  `json:"unit"`
}

// DiffShape compares a single Query Shape across before and after logs.
type DiffShape struct {
	Key            string  `json:"key"`
	Namespace      string  `json:"namespace"`
	Command        string  `json:"command"`
	Shape          string  `json:"shape"`
	Status         string  `json:"status"` // "improved", "regressed", "resolved", "new"
	BeforeCount    int64   `json:"beforeCount"`
	AfterCount     int64   `json:"afterCount"`
	BeforeCPUPerHr float64 `json:"beforeCpuSecPerHour"`
	AfterCPUPerHr  float64 `json:"afterCpuSecPerHour"`
	CPURatePct     float64 `json:"cpuRatePctChange"`
	BeforeDurPerHr float64 `json:"beforeDurSecPerHour"`
	AfterDurPerHr  float64 `json:"afterDurSecPerHour"`
	BeforeReadGBHr float64 `json:"beforeReadGbPerHour"`
	AfterReadGBHr  float64 `json:"afterReadGbPerHour"`
	BeforeCollscan int64   `json:"beforeCollscan"`
	AfterCollscan  int64   `json:"afterCollscan"`
}

// DiffResult summarizes before/after optimization verification.
type DiffResult struct {
	BeforeLabel string        `json:"beforeLabel"`
	AfterLabel  string        `json:"afterLabel"`
	Before      *Analysis     `json:"before"`
	After       *Analysis     `json:"after"`
	UseCPU      bool          `json:"useCpu"`
	Summary     []DiffMetrics `json:"summary"`
	Improved    []DiffShape   `json:"improved"`
	Regressed   []DiffShape   `json:"regressed"`
}
