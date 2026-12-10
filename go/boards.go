package main

import (
	"encoding/json"
	"math"
)

func matches(mode, stored string, answer json.RawMessage) bool {
	switch mode {
	case "slider", "slider-v2":
		var supplied *float64
		var expected float64
		return json.Unmarshal(answer, &supplied) == nil && supplied != nil &&
			json.Unmarshal([]byte(stored), &expected) == nil && math.Abs(*supplied-expected) <= 1.25
	case "curve":
		var supplied []*float64
		var expected []float64
		return json.Unmarshal(answer, &supplied) == nil && len(supplied) == 2 &&
			json.Unmarshal([]byte(stored), &expected) == nil && len(expected) == 2 &&
			supplied[0] != nil && supplied[1] != nil &&
			math.Abs(*supplied[0]-expected[0]) <= 2 && math.Abs(*supplied[1]-expected[1]) <= 2
	case "text", "icon":
		type point struct{ X, Y *int }
		var supplied, expected []point
		if json.Unmarshal(answer, &supplied) != nil || json.Unmarshal([]byte(stored), &expected) != nil ||
			len(supplied) != len(expected) || (len(supplied) != 3 && (mode != "text" || len(supplied) != 4)) {
			return false
		}
		for i, p := range supplied {
			if p.X == nil || p.Y == nil || *p.X < 0 || *p.X >= 300 || *p.Y < 0 || *p.Y >= 150 ||
				expected[i].X == nil || expected[i].Y == nil {
				return false
			}
			dx, dy := *p.X-*expected[i].X, *p.Y-*expected[i].Y
			if dx*dx+dy*dy > 625 {
				return false
			}
		}
		return true
	default:
		return false
	}
}
