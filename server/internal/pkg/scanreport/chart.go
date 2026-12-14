package scanreport

import (
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"math"

	"ManScan/server/internal/model/dto"
)

// writeChart draws a distribution ring. Clockwise segments follow the adjacent
// table's row order. An empty distribution remains gray rather than fabricating data.
func writeChart(output io.Writer, rows []dto.ScanReportStatistic) error {
	palette := []color.RGBA{{220, 70, 64, 255}, {242, 151, 48, 255}, {39, 151, 206, 255}, {63, 175, 128, 255}, {139, 116, 194, 255}, {140, 151, 165, 255}}
	canvas := image.NewRGBA(image.Rect(0, 0, 960, 480))
	draw.Draw(canvas, canvas.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	total := 0
	for _, row := range rows {
		total += row.Count
	}
	for y := 30; y < 450; y++ {
		for x := 270; x < 690; x++ {
			dx, dy := float64(x-480), float64(y-240)
			distance := dx*dx + dy*dy
			if distance < 115*115 || distance > 210*210 {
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
						shade = palette[i%len(palette)]
						break
					}
				}
			}
			canvas.SetRGBA(x, y, shade)
		}
	}
	return png.Encode(output, canvas)
}
