package scanruntime

import (
	"testing"
	"time"
)

func TestScreenshotOutcomesRemainVisibleAcrossLogTransports(t *testing.T) {
	state, err := NewState(1, "screenshot-logs", "fixture", 2, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	subscriber, unsubscribe := state.Subscribe()
	defer unsubscribe()
	state.Append("info", ScreenshotTargetSucceeded, "域名 first.example.test:443 截图获取成功，已保存到数据库")
	state.Append("error", ScreenshotTargetFailed, "域名 second.example.test:443 截图获取失败：页面截图失败，页面截图为空白")
	state.Append("error", "stderr", "private scanner diagnostic")
	state.Append("warn", "asset_domain_screenshot_failed", "private stage diagnostic")
	check := func(events []TaskLogEvent) {
		t.Helper()
		if len(events) != 2 || events[0].Type != ScreenshotTargetSucceeded || events[1].Type != ScreenshotTargetFailed {
			t.Fatalf("unexpected visible events: %+v", events)
		}
	}
	check(FilterFrontendLogEvents(state.EventsSince(0, 100).Events))
	check(state.FrontendEventsBefore(0, 100).Events)
	events, _, _, err := ReadFrontendLogEventsBeforeFromFile(state.LogFilePath, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	check(events)
	var streamed []TaskLogEvent
	for i := 0; i < 4; i++ {
		select {
		case event := <-subscriber:
			if !ShouldHideFrontendLogEvent(event) {
				streamed = append(streamed, event)
			}
		case <-time.After(time.Second):
			t.Fatal("missing live event")
		}
	}
	check(streamed)
	if progress := state.SnapshotProgress(); progress.LastMessage != streamed[1].Message || progress.Matched != 0 || progress.Errors != 0 {
		t.Fatalf("unexpected progress: %+v", progress)
	}
}
