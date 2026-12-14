package scanreport

import (
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"math"

	"ManScan/server/internal/model/dto"
)

func chartColor(index int) color.RGBA {
	palette := [...]color.RGBA{{220, 70, 64, 255}, {242, 151, 48, 255}, {39, 151, 206, 255}, {63, 175, 128, 255}, {139, 116, 194, 255}, {140, 151, 165, 255}}
	return palette[index%len(palette)]
}

func chartLegendColor(index int) string {
	shade := chartColor(index)
	return fmt.Sprintf("%02X%02X%02X", shade.R, shade.G, shade.B)
}

func chartHasData(rows []dto.ScanReportStatistic) bool {
	for _, row := range rows {
		if row.Count > 0 {
			return true
		}
	}
	return false
}

// writeChart draws a distribution ring and comparison bars in legend order.
// An empty distribution remains gray rather than fabricating data.
func writeChart(output io.Writer, rows []dto.ScanReportStatistic) error {
	canvas := image.NewRGBA(image.Rect(0, 0, 960, 480))
	draw.Draw(canvas, canvas.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	total := 0
	for _, row := range rows {
		total += row.Count
	}
	for y := 30; y < 450; y++ {
		for x := 30; x < 430; x++ {
			dx, dy := float64(x-230), float64(y-240)
			distance := dx*dx + dy*dy
			if distance < 105*105 || distance > 200*200 {
				continue
			}
			shade := color.RGBA{222, 227, 233, 255}
			if total > 0 {
				angle := math.Atan2(dy, dx) + math.Pi/2
				if angle < 0 {
					angle += 2 * math.Pi
				}
				fraction, sum := angle/(2*math.Pi), 0
				for i, row := range rows {
					sum += row.Count
					if fraction < float64(sum)/float64(total) {
						shade = chartColor(i)
						break
					}
				}
			}
			canvas.SetRGBA(x, y, shade)
		}
	}
	maxCount := 0
	for _, row := range rows {
		if row.Count > maxCount {
			maxCount = row.Count
		}
	}
	for i, row := range rows {
		y := 48 + i*58
		if y+24 > 450 {
			break
		}
		barWidth := 0
		if maxCount > 0 && row.Count > 0 {
			barWidth = max(1, int(450*float64(row.Count)/float64(maxCount)))
		}
		barColor := chartColor(i)
		for py := y; py < y+24; py++ {
			for px := 480; px < 930; px++ {
				shade := color.RGBA{232, 236, 240, 255}
				if px < 480+barWidth {
					shade = barColor
				}
				canvas.SetRGBA(px, py, shade)
			}
		}
	}
	return png.Encode(output, canvas)
}
