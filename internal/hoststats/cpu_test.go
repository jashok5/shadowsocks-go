package hoststats

import "testing"

func TestCPUIntervals(t *testing.T) {
	var s Sampler
	if s.sample("cpu 100 0 100 800 0 0 0 0 50 0") != nil {
		t.Fatal("first sample must be unavailable")
	}
	value := s.sample("cpu 120 0 110 870 0 0 0 0 60 0")
	if value == nil || *value != 30 {
		t.Fatalf("want 30%%, got %v", value)
	}
	value = s.sample("cpu 120 0 110 970 0 0 0 0")
	if value == nil || *value != 0 {
		t.Fatal("idle CPU should be a valid zero")
	}
	value = s.sample("cpu 220 0 110 970 0 0 0 0")
	if value == nil || *value != 100 {
		t.Fatal("busy CPU should be 100%")
	}
	if s.sample("cpu 0 0 0 0") != nil {
		t.Fatal("reset must be unavailable")
	}
	if s.sample("broken") != nil {
		t.Fatal("malformed data must be unavailable")
	}
	if s.sample("cpu 100 0 100 800") != nil {
		t.Fatal("recovery must establish baseline")
	}
}
