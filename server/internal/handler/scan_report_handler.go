package handler

import (
	"bytes"
	"errors"
	"mime"
	"net/http"
	"strings"
	"unicode"

	"ManScan/server/internal/pkg/errcode"
	"ManScan/server/internal/pkg/response"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ExportReport downloads a completed DOCX or returns the standard JSON error envelope.
func (h *scanTaskHandler) ExportReport(c *gin.Context) {
	taskID, err := parseTaskID(c.Param("id"))
	if err != nil {
		response.Fail(c, errcode.InvalidParams, err.Error())
		return
	}
	var output bytes.Buffer
	filename, err := h.service.ExportReport(c.Request.Context(), taskID, &output)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			response.Fail(c, errcode.NotFound, "任务不存在")
			return
		}
		response.Fail(c, errcode.InternalServerError, "导出漏洞扫描报告失败")
		return
	}
	filename = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, filename)
	stem := []rune(strings.TrimSuffix(filename, ".docx"))
	if len(stem) > 150 {
		stem = stem[:150]
	}
	filename = string(stem) + ".docx"
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	c.Header("Cache-Control", "no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Data(http.StatusOK, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", output.Bytes())
}
