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
			if part.Name == "word/document.xml" {
				data = populateTableOfContents(data)
			}
			tpl, err := template.New(part.Name).Option("missingkey=error").Funcs(template.FuncMap{"x": xmlText}).Parse(string(data))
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
	for i, rows := range [][]dto.ScanReportStatistic{report.AssetRisks, report.Types, report.Severities} {
		if err := ctx.Err(); err != nil {
			return err
		}
		writer, err := archive.Create(fmt.Sprintf("word/media/chart%d.png", i))
		if err != nil {
			return err
		}
		if err := writeChart(writer, rows); err != nil {
			return err
		}
	}
	return nil
}

func populateTableOfContents(document []byte) []byte {
	const placeholder = `<w:t>右键此处文字--&gt;点击“更新域”，以呈现目录。</w:t>`
	sections := []string{
		"1 综述信息", "1.1 任务信息", "1.2 资产统计", "1.2.1 资产风险分布", "1.2.2 操作系统统计", "1.2.3 服务类型统计",
		"1.3 风险结果统计", "1.3.1 漏洞 TOP5", "1.3.2 漏洞类型 TOP5", "1.3.3 漏洞风险分布", "1.3.3.1 漏洞风险分布总览", "1.3.3.2 资产漏洞分布",
		"2 资产探测结果", "3 漏洞列表", "4 参考标准", "4.1 目标风险等级评判标准", "免责声明",
	}
	var entries strings.Builder
	for i, section := range sections {
		if i > 0 {
			entries.WriteString("</w:t><w:br/><w:t>")
		}
		entries.WriteString(section)
	}
	replacement := []byte("<w:t>" + entries.String() + "</w:t>")
	return bytes.Replace(document, []byte(placeholder), replacement, 1)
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
