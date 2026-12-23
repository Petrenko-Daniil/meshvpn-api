package routes_test

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// watchdogPerRun bounds one pass over the package, which takes seconds. A
// blocked test fails after it, not after go test's ten minute default.
var watchdogPerRun = 2 * time.Minute

func TestMain(m *testing.M) {
	flag.Parse()
	// -count and -cpu repeat the whole package, so the budget grows with them.
	runs := 1
	if count, err := strconv.Atoi(flag.Lookup("test.count").Value.String()); err == nil && count > 1 {
		runs = count
	}
	runs *= 1 + strings.Count(flag.Lookup("test.cpu").Value.String(), ",")
	budget := watchdogPerRun * time.Duration(runs)

	watchdog := time.AfterFunc(budget, func() {
		stacks := make([]byte, 16<<20)
		stacks = stacks[:runtime.Stack(stacks, true)]
		stuck := regexp.MustCompile(`routes_test\.Test[A-Za-z0-9_]+`).FindAllString(string(stacks), -1)
		stuck = slices.DeleteFunc(stuck, func(name string) bool { return name == "routes_test.TestMain" })
		slices.Sort(stuck)
		// The "--- FAIL:" form puts these lines into the CI error annotation.
		fmt.Printf("--- FAIL: TestRoutesWatchdog\n    routes tests still running after %s, so something is blocked\n    built with %s; stuck in: %s\n    goroutine dump follows\n%s\nFAIL\n",
			budget, runtime.Version(), strings.Join(slices.Compact(stuck), ", "), stacks)
		os.Exit(1)
	})
	code := m.Run()
	watchdog.Stop()
	os.Exit(code)
}
