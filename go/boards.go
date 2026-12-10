package main

import (
	"bytes"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"math"
	"math/rand/v2"
)

const width, height = 300, 150

type boardArt struct {
	glyphs map[string][]string
	masks  map[string][]string
	icons  map[string]string
}

type board struct {
	data   map[string]any
	answer any
}

func pngImage(w, h int, pixel func(int, int) color.RGBA) (string, error) {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, pixel(x, y))
		}
	}
	var out bytes.Buffer
	err := png.Encode(&out, img)
	return base64.StdEncoding.EncodeToString(out.Bytes()), err
}

func makeBoard(mode string, art boardArt, rgb []byte, scatter int) (board, error) {
	seed := make([]byte, 32)
	cryptorand.Read(seed)
	rng := rand.New(rand.NewChaCha8([32]byte(seed)))
	// Include the full seed in the local PRNG. It is never sent to the browser.
	ink := color.RGBA{27, 51, 85, 255}
	if mode == "click" {
		return board{map[string]any{}, true}, nil
	}
	a, b := float64(rng.IntN(100)), float64(rng.IntN(100))
	original := func(x, y int) color.RGBA {
		if len(rgb) == width*height*3 {
			at := (y*width + x) * 3
			light := func(o int) uint8 { return uint8((3*int(rgb[at+o]) + 247) / 4) }
			return color.RGBA{light(0), light(1), light(2), 255}
		}
		shade := int(math.Round(17*math.Sin((float64(x)+a)/23) + 16*math.Cos((float64(y)+b)/16)))
		return color.RGBA{uint8(143 + shade), uint8(185 + shade), uint8(205 + int(math.Round(float64(shade)/2))), 255}
	}
	texture := func(x, y int) color.RGBA {
		if scatter == 0 {
			return original(x, y)
		}
		spread := scatter*2 + 1
		sx := max(0, min(width-1, x+(x*37+y*61+int(a))%spread-scatter))
		sy := max(0, min(height-1, y+(x*61+y*13+int(b))%spread-scatter))
		return original(sx, sy)
	}
	if mode == "slider" || mode == "slider-v2" {
		x, y, size, bend := 58+rng.IntN(198), 30+rng.IntN(68), 32, 0
		if mode == "slider-v2" {
			bend, y = 32+rng.IntN(26), 79+rng.IntN(23)
		}
		t := float64(x) / float64(width-size)
		top := float64(y) - float64(bend)*4*t*(1-t)
		angle := math.Atan(-float64(bend) * 4 * (1 - 2*t) / float64(width-size))
		sine, cosine := math.Sincos(angle)
		half := float64(size) / 2
		masks := make([][]string, 0, len(art.masks))
		for _, mask := range art.masks {
			masks = append(masks, mask)
		}
		mask := masks[rng.IntN(len(masks))]
		inside := func(u, v float64) bool {
			return u >= 0 && u < float64(size) && v >= 0 && v < float64(size) &&
				mask[int(v*48/float64(size))][int(u*48/float64(size))] == '1'
		}
		img, err := pngImage(width, height, func(px, py int) color.RGBA {
			dx, dy := float64(px-x)+.5-half, float64(py)+.5-top-half
			if math.Abs(dx) < float64(size) && math.Abs(dy) < float64(size) &&
				inside(cosine*dx+sine*dy+half, -sine*dx+cosine*dy+half) {
				return ink
			}
			return texture(px, py)
		})
		if err != nil {
			return board{}, err
		}
		piece, err := pngImage(size, size, func(px, py int) color.RGBA {
			if !inside(float64(px)+.5, float64(py)+.5) {
				return color.RGBA{}
			}
			dx, dy := float64(px)+.5-half, float64(py)+.5-half
			return original(int(math.Floor(float64(x)+half+cosine*dx-sine*dy)),
				int(math.Floor(top+half+sine*dx+cosine*dy)))
		})
		data := map[string]any{"image": img, "piece": piece, "y": y, "size": size}
		if bend != 0 {
			data["bend"] = bend
		}
		return board{data, x}, err
	}
	if mode == "curve" {
		bend := (2*rng.IntN(2) - 1) * (19 + rng.IntN(36))
		img, err := pngImage(width, height, func(x, y int) color.RGBA {
			u := float64(x-20) / 260
			if u >= 0 && u <= 1 && math.Abs(float64(y-75)-float64(bend)*4*u*(1-u)) < 2 {
				return ink
			}
			return texture(x, y)
		})
		return board{map[string]any{"image": img}, bend}, err
	}
	icon := mode == "icon"
	letters := make([]string, 0, len(art.glyphs))
	if icon {
		for label := range art.icons {
			letters = append(letters, label)
		}
	} else {
		for label := range art.glyphs {
			letters = append(letters, label)
		}
	}
	rng.Shuffle(len(letters), func(i, j int) { letters[i], letters[j] = letters[j], letters[i] })
	targets := rng.Perm(8)[:3]
	prompt := make([]string, len(targets))
	for i, goal := range targets {
		prompt[i] = letters[goal]
		if icon {
			prompt[i] = art.icons[prompt[i]]
		}
	}
	img, err := pngImage(width, height, func(x, y int) color.RGBA {
		label := letters[y/75*4+x/75]
		if icon {
			dx, dy := x%75-13, y%75-13
			if dx >= 0 && dx < 48 && dy >= 0 && dy < 48 && art.masks[label][dy][dx] == '1' {
				return ink
			}
			return texture(x, y)
		}
		gx, gy := x%75-20, y%75-20
		if gx >= 0 && gx < 35 && gy >= 0 && gy < 35 && art.glyphs[label][gy/5][gx/5] == '1' {
			return ink
		}
		return texture(x, y)
	})
	return board{map[string]any{"image": img, "prompt": prompt}, targets}, err
}

func matches(mode, stored string, answer json.RawMessage) bool {
	switch mode {
	case "click":
		return string(answer) == "true"
	case "slider", "slider-v2", "curve":
		var supplied *float64
		var expected float64
		return json.Unmarshal(answer, &supplied) == nil && supplied != nil &&
			json.Unmarshal([]byte(stored), &expected) == nil && *supplied >= expected-2.5 && *supplied <= expected+2.5
	case "text", "icon":
		var points []struct{ X, Y *int }
		var expected []json.RawMessage
		if json.Unmarshal(answer, &points) != nil || json.Unmarshal([]byte(stored), &expected) != nil ||
			len(points) != len(expected) || (len(points) != 3 && (mode != "text" || len(points) != 4)) {
			return false
		}
		for i, point := range points {
			if point.X == nil || point.Y == nil {
				return false
			}
			x, y := *point.X, *point.Y
			if x < 0 || x >= width || y < 0 || y >= height {
				return false
			}
			if mode == "text" && len(expected[i]) > 0 && expected[i][0] == '{' {
				var target struct{ X, Y *int }
				if json.Unmarshal(expected[i], &target) != nil || target.X == nil || target.Y == nil {
					return false
				}
				dx, dy := x-*target.X, y-*target.Y
				if dx*dx+dy*dy > 25*25 {
					return false
				}
			} else {
				var cell *int
				if json.Unmarshal(expected[i], &cell) != nil || cell == nil || y/75*4+x/75 != *cell {
					return false
				}
			}
		}
		return true
	default:
		return false
	}
}
