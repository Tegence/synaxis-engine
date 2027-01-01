package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCloudRunLinesCarryASeverity(t *testing.T) {
	var cloud, own bytes.Buffer
	newLogger(&cloud, true).Warn("tool call failed", "level", "kept")
	newLogger(&own, false).Warn("tool call failed")
	if !strings.Contains(cloud.String(), `"severity":"WARNING","msg":"tool call failed","level":"kept"`) {
		t.Fatalf("on Cloud Run: %s", cloud.String())
	}
	if !strings.Contains(own.String(), `"level":"WARN","msg":"tool call failed"`) || strings.Contains(own.String(), "severity") {
		t.Fatalf("elsewhere: %s", own.String())
	}
}
