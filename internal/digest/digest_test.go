package digest

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
	"testing"
)

func TestParseAndAnalyzeFormats(t *testing.T) {
	// Mix of Logv2 (7.0, Extended JSON, getMore unwrapping), Logv2 4.4 (no cpuNanos), noise, invalid JSON, and system.profile.
	logv2 := strings.Join([]string{
		`{"t":{"$date":"2026-11-15T10:00:00Z"},"s":"I","c":"NETWORK","msg":"Connection accepted"}`,
		`not-valid-json`,
		`{"t":{"$date":{"$numberLong":"1763200860000"}},"msg":"Slow query","attr":{"type":"command","ns":"game.orders","command":{"find":"orders","filter":{"status":"paid","tenantId":"t_1"},"sort":{"createdAt":-1}},"planSummary":"COLLSCAN","docsExamined":{"$numberLong":"5000"},"keysExamined":{"$numberInt":"0"},"nreturned":10,"durationMillis":420,"cpuNanos":{"$numberLong":"300000000"},"storage":{"data":{"bytesRead":{"$numberLong":"2097152"}}}}}`,
		// Same shape with reversed filter keys + getMore originatingCommand must merge into the same shape!
		`{"t":{"$date":"2026-11-15T10:02:00Z"},"msg":"Slow query","attr":{"type":"getmore","ns":"game.orders","command":{"getMore":{"$numberLong":"12345"},"collection":"orders"},"originatingCommand":{"find":"orders","filter":{"tenantId":"t_2","status":"open"},"sort":{"createdAt":-1}},"planSummary":"COLLSCAN","docsExamined":3000,"keysExamined":0,"nreturned":5,"durationMillis":280,"cpuNanos":200000000,"storage":{"data":{"bytesRead":1048576}}}}`,
	}, "\n")

	a, err := AnalyzeReader(strings.NewReader(logv2), "test.log", AnalyzeOptions{TopN: 10})
	if err != nil {
		t.Fatalf("AnalyzeReader error: %v", err)
	}
	if a.ParseStats.InvalidJSON != 0 {
		// "not-valid-json" is skipped before json.Unmarshal by fast pre-filter.
		t.Fatalf("expected 0 invalid JSON via fast pre-filter, got %d", a.ParseStats.InvalidJSON)
	}
	if a.TotalCount != 2 {
		t.Fatalf("expected 2 slow events, got %d", a.TotalCount)
	}
	if len(a.TopShapes) != 1 {
		t.Fatalf("expected reversed keys and getMore originatingCommand to merge into 1 shape, got %d: %+v", len(a.TopShapes), a.TopShapes)
	}
	st := a.TopShapes[0]
	if st.TotalDocs != 8000 || st.CollscanCount != 2 || st.Command != "find" {
		t.Fatalf("unexpected merged stats: %+v", st)
	}
	if !a.HasCPU || a.EffectiveSortBy != SortCPU {
		t.Fatalf("expected HasCPU=true and SortCPU, got HasCPU=%v Sort=%s", a.HasCPU, a.EffectiveSortBy)
	}
}

func TestSystemProfileAndFallbackSortDuration(t *testing.T) {
	// system.profile entries lack cpuNanos -> default SortCPU must smoothly fall back to SortDuration.
	profile := strings.Join([]string{
		`{"op":"query","ns":"shop.items","ts":{"$date":"2026-11-15T10:00:00Z"},"millis":310,"docsExamined":12000,"keysExamined":0,"nreturned":5,"planSummary":"COLLSCAN","command":{"find":"items","filter":{"sku":"abc","stock":{"$gt":0}},"sort":{"price":1}}}`,
		`{"op":"update","ns":"shop.items","ts":{"$date":"2026-11-15T10:01:00Z"},"millis":150,"query":{"sku":"xyz"},"planSummary":"IXSCAN { sku: 1 }","docsExamined":1,"keysExamined":1}`,
	}, "\n")

	a, err := AnalyzeReader(strings.NewReader(profile), "profile.jsonl", AnalyzeOptions{SortBy: SortCPU})
	if err != nil {
		t.Fatalf("AnalyzeReader profile error: %v", err)
	}
	if a.HasCPU {
		t.Fatalf("expected HasCPU=false for system.profile")
	}
	if a.EffectiveSortBy != SortDuration {
		t.Fatalf("expected fallback EffectiveSortBy=duration, got %s", a.EffectiveSortBy)
	}
	if a.ParseStats.SourceFormat != "system.profile JSONL" {
		t.Fatalf("unexpected source format: %s", a.ParseStats.SourceFormat)
	}
	if len(a.AllShapes) != 2 {
		t.Fatalf("expected 2 shapes, got %d", len(a.AllShapes))
	}
}

func TestGzipAndLargeLineResilience(t *testing.T) {
	// Build a >1MB single JSON line with a huge $in array (exceeds default bufio.Scanner 64KB limit).
	var ids strings.Builder
	ids.WriteByte('[')
	for i := 0; i < 65000; i++ {
		if i > 0 {
			ids.WriteByte(',')
		}
		fmt.Fprintf(&ids, `"id_%012d"`, i)
	}
	ids.WriteByte(']')

	bigLine := fmt.Sprintf(`{"t":{"$date":"2026-11-15T10:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"orders.ledger","command":{"find":"ledger","filter":{"merchantId":"m1","orderId":{"$in":%s}},"sort":{"ts":-1}},"planSummary":"IXSCAN { merchantId: 1 }, SORT","hasSortStage":true,"keysExamined":90000,"docsExamined":5000,"nreturned":100,"durationMillis":850,"cpuNanos":500000000}}`, ids.String())
	if len(bigLine) <= 1<<20 {
		t.Fatalf("expected bigLine > 1 MiB, got %d", len(bigLine))
	}

	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte(bigLine + "\n"))
	// Also append a corrupted JSON line that contains "Slow query" to verify InvalidJSON counting.
	_, _ = zw.Write([]byte(`{"msg":"Slow query", broken_json` + "\n"))
	_ = zw.Close()

	a, err := AnalyzeReader(&gzBuf, "huge.log.gz", AnalyzeOptions{})
	if err != nil {
		t.Fatalf("AnalyzeReader gzip large line failed: %v", err)
	}
	if a.TotalCount != 1 {
		t.Fatalf("expected 1 parsed large line, got %d", a.TotalCount)
	}
	if a.ParseStats.InvalidJSON != 1 {
		t.Fatalf("expected 1 invalid json line, got %d", a.ParseStats.InvalidJSON)
	}
	if a.TopShapes[0].MaxInLen != 65000 {
		t.Fatalf("expected MaxInLen=65000, got %d", a.TopShapes[0].MaxInLen)
	}
}

func TestOversizedLineSkippedCleanly(t *testing.T) {
	// Line exceeding 16 MiB must be skipped cleanly without OOM or error.
	huge := `{"msg":"Slow query","pad":"` + strings.Repeat("a", maxLineSizeBytes+1024) + `"}` + "\n"
	valid := `{"t":{"$date":"2026-11-15T10:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"db.c","command":{"find":"c","filter":{"k":"v"}},"planSummary":"COLLSCAN","docsExamined":10,"durationMillis":120}}` + "\n"

	a, err := AnalyzeReader(strings.NewReader(huge+valid), "oversized.log", AnalyzeOptions{})
	if err != nil {
		t.Fatalf("unexpected error on oversized line: %v", err)
	}
	if a.ParseStats.OversizedLines != 1 || a.TotalCount != 1 {
		t.Fatalf("expected OversizedLines=1 and TotalCount=1, got %+v / %d", a.ParseStats, a.TotalCount)
	}
}

func TestRulesESRAndCrossCollectionWriteElevation(t *testing.T) {
	var lines []string
	// 1. COLLSCAN on write-hot game.players -> must trigger MONGO-COLLSCAN-001 elevated to HIGH RISK with ESR order (Equality -> Sort -> Range).
	for i := 0; i < 3; i++ {
		lines = append(lines, fmt.Sprintf(`{"t":{"$date":"2026-11-15T10:0%d:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"game.players","command":{"find":"players","filter":{"operatorId":1,"status":"active","createdAt":{"$gte":"2026-11-01"}},"sort":{"score":-1}},"planSummary":"COLLSCAN","docsExamined":100000,"nreturned":5,"durationMillis":1200,"cpuNanos":900000000,"storage":{"data":{"bytesRead":20971520}}}}`, i))
	}
	// 60 heavy writes on game.players -> triggers MONGO-WRITE-001 AND elevates COLLSCAN on game.players to HIGH RISK.
	for i := 0; i < 60; i++ {
		lines = append(lines, `{"t":{"$date":"2026-11-15T10:10:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"game.players","command":{"update":"players","updates":[{"q":{"playerId":"p1"},"u":{"$inc":{"gold":1}}}]},"planSummary":"IXSCAN { playerId: 1 }","docsExamined":1,"durationMillis":110,"cpuNanos":40000000,"locks":{"Collection":{"acquireCount":{"w":2}}},"flowControl":{"acquireCount":1,"acquireWaitCount":1,"timeAcquiringMicros":15000}}}`)
	}
	// 2. High-return bulk read -> MONGO-BULK-001.
	lines = append(lines, `{"t":{"$date":"2026-11-15T10:15:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"raw.spins","command":{"find":"spins","filter":{"selected":true}},"planSummary":"IXSCAN { selected: 1 }","keysExamined":60000,"docsExamined":60000,"nreturned":55000,"durationMillis":1500,"cpuNanos":800000000,"storage":{"data":{"bytesRead":31457280}}}}`)
	// 3. Replanned thrashing -> MONGO-REPLAN-001.
	for i := 0; i < 6; i++ {
		lines = append(lines, `{"t":{"$date":"2026-11-15T10:20:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"billing.inv","command":{"find":"inv","filter":{"org":"o1"}},"planSummary":"IXSCAN { org: 1 }","replanned":true,"keysExamined":200,"docsExamined":100,"nreturned":10,"durationMillis":150,"cpuNanos":10000000}}`)
	}
	// 4. IXSCAN + large $in + SORT -> MONGO-IXSCAN-001.
	var inArr []string
	for i := 0; i < 120; i++ {
		inArr = append(inArr, fmt.Sprintf(`"x%d"`, i))
	}
	lines = append(lines, fmt.Sprintf(`{"t":{"$date":"2026-11-15T10:25:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"orders.tx","command":{"find":"tx","filter":{"m":"m1","id":{"$in":[%s]}},"sort":{"at":-1}},"planSummary":"IXSCAN { m: 1 }, SORT","hasSortStage":true,"keysExamined":40000,"docsExamined":1000,"nreturned":100,"durationMillis":300,"cpuNanos":200000000}}`, strings.Join(inArr, ",")))

	a, err := AnalyzeReader(strings.NewReader(strings.Join(lines, "\n")), "rules.log", AnalyzeOptions{})
	if err != nil {
		t.Fatalf("AnalyzeReader error: %v", err)
	}

	seenRules := make(map[string]Finding)
	for _, f := range a.Findings {
		seenRules[f.RuleID] = f
	}
	for _, want := range []string{"MONGO-COLLSCAN-001", "MONGO-IXSCAN-001", "MONGO-WRITE-001", "MONGO-BULK-001", "MONGO-REPLAN-001"} {
		if _, ok := seenRules[want]; !ok {
			t.Fatalf("expected rule %s to fire; got findings: %+v", want, a.Findings)
		}
	}

	collFinding := seenRules["MONGO-COLLSCAN-001"]
	if collFinding.Risk != RiskHigh {
		t.Fatalf("expected cross-collection write risk elevation to HIGH RISK, got %s", collFinding.Risk)
	}
	wantIdx := `db.getCollection("players").createIndex({ operatorId: 1, status: 1, score: -1, createdAt: 1 })`
	if collFinding.CandidateIndex != wantIdx {
		t.Fatalf("unexpected ESR candidate index:\n got: %s\nwant: %s", collFinding.CandidateIndex, wantIdx)
	}
}

func TestDiffHourlyNormalization(t *testing.T) {
	// Before: 2-hour window, 20s CPU total -> 10s/hr.
	// After:  1-hour window,  2s CPU total ->  2s/hr (-80%/hr rate, -90% raw).
	beforeLog := strings.Join([]string{
		`{"t":{"$date":"2026-11-15T10:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"app.users","command":{"find":"users","filter":{"email":"a@b.c"}},"planSummary":"COLLSCAN","docsExamined":10000,"durationMillis":10000,"cpuNanos":10000000000}}`,
		`{"t":{"$date":"2026-11-15T12:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"app.users","command":{"find":"users","filter":{"email":"d@e.f"}},"planSummary":"COLLSCAN","docsExamined":10000,"durationMillis":10000,"cpuNanos":10000000000}}`,
	}, "\n")
	afterLog := strings.Join([]string{
		`{"t":{"$date":"2026-11-16T10:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"app.users","command":{"find":"users","filter":{"email":"a@b.c"}},"planSummary":"IXSCAN { email: 1 }","docsExamined":1,"durationMillis":1000,"cpuNanos":1000000000}}`,
		`{"t":{"$date":"2026-11-16T11:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"app.users","command":{"find":"users","filter":{"email":"d@e.f"}},"planSummary":"IXSCAN { email: 1 }","docsExamined":1,"durationMillis":1000,"cpuNanos":1000000000}}`,
	}, "\n")

	b, err := AnalyzeReader(strings.NewReader(beforeLog), "before.log", AnalyzeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := AnalyzeReader(strings.NewReader(afterLog), "after.log", AnalyzeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d := Compare(b, a, "before.log", "after.log")
	if len(d.Improved) != 1 {
		t.Fatalf("expected 1 improved shape, got %d", len(d.Improved))
	}
	imp := d.Improved[0]
	if imp.BeforeCPUPerHr != 10 || imp.AfterCPUPerHr != 2 || imp.CPURatePct != -80 {
		t.Fatalf("unexpected hourly normalization: %+v", imp)
	}
}

func TestFlowControlFalsePositiveAndDurationOnlySort(t *testing.T) {
	var lines []string
	// Small benign writes with flowControl.acquireCount > 0 but ZERO acquireWaitCount/timeAcquiringMicros must NOT trigger MONGO-WRITE-001.
	for i := 0; i < 20; i++ {
		lines = append(lines, `{"t":{"$date":"2026-11-15T10:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"testdb.favorites","command":{"insert":"favorites","documents":[{"a":1}]},"durationMillis":5,"locks":{"Collection":{"acquireCount":{"w":2}}},"flowControl":{"acquireCount":2}}}`)
	}
	// Heavy writes without cpuNanos (e.g. macOS/Windows mongod.log) must trigger MONGO-WRITE-001 and rank above smaller findings by DurMs.
	for i := 0; i < 150; i++ {
		lines = append(lines, `{"t":{"$date":"2026-11-15T10:01:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"testdb.big","command":{"insert":"big","documents":[{"a":1}]},"durationMillis":120,"locks":{"Collection":{"acquireCount":{"w":4}}},"flowControl":{"acquireCount":1}}}`)
	}
	// Minor 303-doc, 500ms COLLSCAN must NOT trigger MONGO-COLLSCAN-001.
	lines = append(lines, `{"t":{"$date":"2026-11-15T10:02:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"testdb.vehicles","command":{"find":"vehicles","filter":{}},"planSummary":"COLLSCAN","docsExamined":303,"nreturned":303,"durationMillis":500}}`)

	a, err := AnalyzeReader(strings.NewReader(strings.Join(lines, "\n")), "hatchet.log", AnalyzeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if a.HasCPU {
		t.Fatalf("expected HasCPU=false")
	}
	if len(a.Findings) != 1 {
		t.Fatalf("expected exactly 1 finding (testdb.big insert), got %d: %+v", len(a.Findings), a.Findings)
	}
	f := a.Findings[0]
	if f.Namespace != "testdb.big" || f.RuleID != "MONGO-WRITE-001" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if strings.Contains(f.Detail, "0.0s CPU") {
		t.Fatalf("duration-only log must not print '0.0s CPU': %s", f.Detail)
	}
}

func TestLogv2PerOpUpdateRemoveBatchAndAdminShapes(t *testing.T) {
	lines := strings.Join([]string{
		`{"t":{"$date":"2026-11-15T10:00:00Z"},"msg":"Slow query","attr":{"type":"update","ns":"testdb.__examples","command":{"q":{"email":"a@b.com"},"u":{"$set":{"timestamp":1}},"multi":false,"upsert":false},"planSummary":"IXSCAN { email: 1 }","docsExamined":1,"keysExamined":1,"durationMillis":120}}`,
		`{"t":{"$date":"2026-11-15T10:00:01Z"},"msg":"Slow query","attr":{"type":"remove","ns":"testdb.__examples","command":{"q":{"email":"b@c.com"},"limit":1},"planSummary":"IXSCAN { email: 1 }","docsExamined":1,"keysExamined":1,"durationMillis":120}}`,
		`{"t":{"$date":"2026-11-15T10:00:02Z"},"msg":"Slow query","attr":{"type":"command","ns":"testdb.$cmd","command":{"update":"__examples","ordered":true},"durationMillis":200}}`,
		`{"t":{"$date":"2026-11-15T10:00:03Z"},"msg":"Slow query","attr":{"type":"command","ns":"admin.$cmd","command":{"hello":true,"maxAwaitTimeMS":10000},"durationMillis":110}}`,
		`{"t":{"$date":"2026-11-15T10:00:04Z"},"msg":"Slow query","attr":{"type":"command","ns":"testdb.employees","command":{"listIndexes":"employees"},"durationMillis":125}}`,
	}, "\n")

	a, err := AnalyzeReader(strings.NewReader(lines), "shapes.log", AnalyzeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, s := range a.AllShapes {
		got[s.Namespace+"|"+s.Command] = s.Shape
	}
	if got["testdb.__examples|update"] != "filter={email:?}" {
		t.Fatalf("unexpected update shape: %q", got["testdb.__examples|update"])
	}
	if got["testdb.__examples|delete"] != "filter={email:?}" {
		t.Fatalf("unexpected delete shape: %q", got["testdb.__examples|delete"])
	}
	if got["testdb.$cmd|update"] != "batch(update:__examples)" {
		t.Fatalf("unexpected $cmd batch shape: %q", got["testdb.$cmd|update"])
	}
	if got["admin.$cmd|command"] != "cmd=hello(topology-await)" {
		t.Fatalf("unexpected hello shape: %q", got["admin.$cmd|command"])
	}
	if got["testdb.employees|command"] != "cmd={listIndexes:?}" {
		t.Fatalf("unexpected admin command shape: %q", got["testdb.employees|command"])
	}
}

func BenchmarkAnalyzeLargeStream(b *testing.B) {
	line := `{"t":{"$date":"2026-11-15T10:00:00Z"},"s":"I","c":"COMMAND","msg":"Slow query","attr":{"type":"command","ns":"game.players","command":{"find":"players","filter":{"operatorId":42,"status":"active","createdAt":{"$gte":"2026-11-01"}},"sort":{"createdAt":-1}},"planSummary":"IXSCAN { operatorId: 1, status: 1, createdAt: -1 }","keysExamined":120,"docsExamined":120,"nreturned":20,"durationMillis":145,"cpuNanos":35000000,"storage":{"data":{"bytesRead":65536}}}}` + "\n"
	noise := `{"t":{"$date":"2026-11-15T10:00:00Z"},"s":"I","c":"NETWORK","msg":"Connection accepted","attr":{"remote":"10.0.0.1:1234"}}` + "\n"

	var payload bytes.Buffer
	for i := 0; i < 2000; i++ {
		if i%5 == 0 {
			payload.WriteString(line)
		} else {
			payload.WriteString(noise)
		}
	}
	data := payload.Bytes()

	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := AnalyzeReader(bytes.NewReader(data), "bench.log", AnalyzeOptions{TopN: 20}); err != nil {
			b.Fatal(err)
		}
	}
}
