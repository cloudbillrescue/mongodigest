package demo

import (
	"fmt"
	"strings"
	"time"
)

// BeforeLog returns a deterministic synthetic MongoDB 7.0 JSON slow log (~1,200 lines across 2 hours)
// illustrating real production failure modes: noisy benign queries masking deadly COLLSCANs,
// write-hot collection lock contention, large-$in IXSCAN+SORT traps, bulk reads, and replanning.
func BeforeLog() string {
	var b strings.Builder
	b.Grow(512 * 1024)
	start := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)

	// Non-slow informational lines to demonstrate noise skipping.
	for i := 0; i < 30; i++ {
		ts := start.Add(time.Duration(i*4) * time.Minute).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"NETWORK","id":22943,"msg":"Connection accepted","attr":{"remote":"10.0.1.%d:51234"}}`+"\n", ts, 10+i)
	}

	// 1. 800 noisy benign auth.sessions lookups (high count, tiny cost).
	for i := 0; i < 800; i++ {
		ts := start.Add(time.Duration(i*9) * time.Second).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"COMMAND","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"auth.sessions","command":{"find":"sessions","filter":{"sessionToken":"tok_%d","active":true}},"planSummary":"IXSCAN { sessionToken: 1 }","keysExamined":1,"docsExamined":1,"nreturned":1,"durationMillis":105,"cpuNanos":1800000,"storage":{"data":{"bytesRead":4096,"timeReadingMicros":120}}}}`+"\n", ts, i)
	}

	// 2a. 10 low-count deadly COLLSCANs on analytics.player_events (driving massive CPU & disk reads).
	for i := 0; i < 10; i++ {
		ts := start.Add(time.Duration(i*11+3) * time.Minute).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"COMMAND","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"analytics.player_events","command":{"find":"player_events","filter":{"tenantId":"studio_%d","eventType":"purchase","createdAt":{"$gte":"2026-11-01T00:00:00Z"}},"sort":{"createdAt":-1}},"planSummary":"COLLSCAN, SORT","hasSortStage":true,"keysExamined":0,"docsExamined":4200000,"nreturned":48,"durationMillis":18400,"cpuNanos":14200000000,"storage":{"data":{"bytesRead":2147483648,"timeReadingMicros":9200000}}}}`+"\n", ts, i%3)
	}

	// 2b. 6 deadly COLLSCANs on game.players (which is ALSO a write-hot collection -> elevated to HIGH RISK).
	for i := 0; i < 6; i++ {
		ts := start.Add(time.Duration(i*17+5) * time.Minute).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"COMMAND","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"game.players","command":{"find":"players","filter":{"operatorId":%d,"vipTier":"gold","lastLoginAt":{"$gte":"2026-11-10T00:00:00Z"}},"sort":{"lastLoginAt":-1}},"planSummary":"COLLSCAN","keysExamined":0,"docsExamined":1850000,"nreturned":120,"durationMillis":9800,"cpuNanos":7600000000,"storage":{"data":{"bytesRead":943718400,"timeReadingMicros":4100000}}}}`+"\n", ts, 100+i)
	}

	// 3. 250 heavy writes on game.players causing collection write locks and flow-control waits.
	for i := 0; i < 250; i++ {
		ts := start.Add(time.Duration(i*28) * time.Second).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"WRITE","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"game.players","command":{"update":"players","updates":[{"q":{"playerId":"p_%d"},"u":{"$inc":{"balance":10}}}]},"planSummary":"IXSCAN { playerId: 1 }","keysExamined":1,"docsExamined":1,"durationMillis":165,"cpuNanos":110000000,"locks":{"Collection":{"acquireCount":{"w":2}}},"flowControl":{"acquireCount":1,"acquireWaitCount":1,"timeAcquiringMicros":12000}}}`+"\n", ts, i)
	}

	// 4. 60 IXSCAN + large $in + SORT traps on orders.ledger.
	inList := buildIDList(180)
	for i := 0; i < 60; i++ {
		ts := start.Add(time.Duration(i*110) * time.Second).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"COMMAND","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"orders.ledger","command":{"find":"ledger","filter":{"merchantId":"m_%d","orderId":{"$in":%s}},"sort":{"settledAt":-1}},"planSummary":"IXSCAN { merchantId: 1, orderId: 1 }, SORT","hasSortStage":true,"keysExamined":95000,"docsExamined":4200,"nreturned":180,"durationMillis":640,"cpuNanos":390000000,"storage":{"data":{"bytesRead":33554432,"timeReadingMicros":180000}}}}`+"\n", ts, i%5, inList)
	}

	// 5. 30 high-return bulk reads on catalog.data (returning ~90% of examined docs).
	for i := 0; i < 30; i++ {
		ts := start.Add(time.Duration(i*210) * time.Second).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"COMMAND","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"catalog.data","command":{"find":"data","filter":{"gameCode":"slot_%d","selected":true}},"planSummary":"IXSCAN { gameCode: 1 }","keysExamined":52000,"docsExamined":52000,"nreturned":47500,"durationMillis":1950,"cpuNanos":1250000000,"storage":{"data":{"bytesRead":134217728,"timeReadingMicros":620000}}}}`+"\n", ts, i%4)
	}

	// 6. 15 plan-cache thrashing queries on billing.invoices.
	for i := 0; i < 15; i++ {
		ts := start.Add(time.Duration(i*7+2) * time.Minute).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"COMMAND","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"billing.invoices","command":{"find":"invoices","filter":{"accountId":"acc_%d","status":"open"}},"planSummary":"IXSCAN { accountId: 1 }","replanned":true,"keysExamined":2400,"docsExamined":900,"nreturned":12,"durationMillis":240,"cpuNanos":120000000}}`+"\n", ts, i%3)
	}

	return b.String()
}

// AfterLog returns a deterministic synthetic MongoDB 7.0 slow log (~400 lines across 1 hour)
// reflecting post-optimization results (ESR indexes deployed, $in chunked, bulk read cached).
func AfterLog() string {
	var b strings.Builder
	b.Grow(160 * 1024)
	start := time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)

	// Remaining benign auth.sessions lookups (at half the window -> same hourly rate).
	for i := 0; i < 360; i++ {
		ts := start.Add(time.Duration(i*10) * time.Second).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"COMMAND","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"auth.sessions","command":{"find":"sessions","filter":{"sessionToken":"tok_%d","active":true}},"planSummary":"IXSCAN { sessionToken: 1 }","keysExamined":1,"docsExamined":1,"nreturned":1,"durationMillis":102,"cpuNanos":1700000,"storage":{"data":{"bytesRead":4096,"timeReadingMicros":110}}}}`+"\n", ts, i)
	}

	// Fixed analytics.player_events (now IXSCAN with tiny latency/read).
	for i := 0; i < 2; i++ {
		ts := start.Add(time.Duration(i*20+5) * time.Minute).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"COMMAND","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"analytics.player_events","command":{"find":"player_events","filter":{"tenantId":"studio_%d","eventType":"purchase","createdAt":{"$gte":"2026-11-01T00:00:00Z"}},"sort":{"createdAt":-1}},"planSummary":"IXSCAN { tenantId: 1, eventType: 1, createdAt: -1 }","keysExamined":52,"docsExamined":48,"nreturned":48,"durationMillis":112,"cpuNanos":14000000,"storage":{"data":{"bytesRead":65536,"timeReadingMicros":900}}}}`+"\n", ts, i)
	}

	// Batch-reduced writes on game.players.
	for i := 0; i < 35; i++ {
		ts := start.Add(time.Duration(i*95) * time.Second).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"WRITE","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"game.players","command":{"update":"players","updates":[{"q":{"playerId":"p_%d"},"u":{"$inc":{"balance":10}}}]},"planSummary":"IXSCAN { playerId: 1 }","keysExamined":1,"docsExamined":1,"durationMillis":118,"cpuNanos":45000000,"locks":{"Collection":{"acquireCount":{"w":1}}}}}`+"\n", ts, i)
	}

	// One minor newly surfaced report query.
	for i := 0; i < 3; i++ {
		ts := start.Add(time.Duration(i*15+10) * time.Minute).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"t":{"$date":%q},"s":"I","c":"COMMAND","id":51803,"msg":"Slow query","attr":{"type":"command","ns":"reports.daily_summary","command":{"find":"daily_summary","filter":{"day":"2026-11-16"}},"planSummary":"IXSCAN { day: 1 }","keysExamined":200,"docsExamined":200,"nreturned":200,"durationMillis":140,"cpuNanos":38000000,"storage":{"data":{"bytesRead":524288,"timeReadingMicros":2400}}}}`+"\n", ts)
	}

	return b.String()
}

func buildIDList(n int) string {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"ord_%04d"`, i)
	}
	b.WriteByte(']')
	return b.String()
}
