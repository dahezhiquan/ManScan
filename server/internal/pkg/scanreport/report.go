// Package scanreport renders scan reports using a sanitized, embedded Word template.
package scanreport

import (
	"archive/zip"
	"bytes"
	"context"
	_ "embed"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"text/template"

	"ManScan/server/internal/model/dto"
)

//go:embed template.docx
var reportTemplate []byte

// Write fills the trusted template; finding content is always encoded as XML text.
func Write(ctx context.Context, output io.Writer, report dto.ScanReport) error {
	source, err := zip.NewReader(bytes.NewReader(reportTemplate), int64(len(reportTemplate)))
	if err != nil {
		return fmt.Errorf("open report template: %w", err)
	}
	archive := zip.NewWriter(contextWriter{ctx: ctx, output: output})
	if err := writeParts(ctx, archive, source, report); err != nil {
		return errorsWithClose(err, archive.Close())
	}
	return archive.Close()
}

func writeParts(ctx context.Context, archive *zip.Writer, source *zip.Reader, report dto.ScanReport) error {
	for _, part := range source.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		reader, err := part.Open()
		if err != nil {
			return err
		}
		data, readErr := io.ReadAll(reader)
		if err := errorsWithClose(readErr, reader.Close()); err != nil {
			return err
		}
		writer, err := archive.Create(part.Name)
		if err != nil {
			return err
		}
		if part.Name == "word/document.xml" || part.Name == "word/header1.xml" {
			tpl, err := template.New(part.Name).Option("missingkey=error").Funcs(template.FuncMap{
				"x": xmlText, "chartColor": chartLegendColor, "chartHasData": chartHasData,
			}).Parse(string(data))
			if err != nil {
				return err
			}
			if err := tpl.Execute(contextWriter{ctx: ctx, output: writer}, report); err != nil {
				return err
			}
		} else if _, err := writer.Write(data); err != nil {
			return err
		}
	}
	charts := []struct {
		name string
		rows []dto.ScanReportStatistic
	}{
		{"asset-risks.png", report.AssetRisks},
		{"vulnerability-severities.png", report.Severities},
	}
	for _, chart := range charts {
		if err := ctx.Err(); err != nil {
			return err
		}
		writer, err := archive.Create("word/media/" + chart.name)
		if err != nil {
			return err
		}
		if err := writeChart(writer, chart.rows); err != nil {
			return err
		}
	}
	return nil
}

type contextWriter struct {
	ctx    context.Context
	output io.Writer
}

func (w contextWriter) Write(data []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	return w.output.Write(data)
}

func errorsWithClose(primary, closeErr error) error {
	if primary != nil {
		return primary
	}
	return closeErr
}

func xmlText(value any) (string, error) {
	text := strings.ToValidUTF8(fmt.Sprint(value), "�")
	text = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && r <= 0xD7FF || r >= 0xE000 && r <= 0xFFFD || r >= 0x10000 && r <= 0x10FFFF {
			return r
		}
		return '�'
	}, text)
	var escaped bytes.Buffer
	if err := xml.EscapeText(&escaped, []byte(text)); err != nil {
		return "", err
	}
	// Word requires explicit line breaks; encoded data cannot inject XML elements.
	return strings.ReplaceAll(strings.ReplaceAll(escaped.String(), "&#xA;", "</w:t><w:br/><w:t xml:space=\"preserve\">"), "&#xD;", ""), nil
}
