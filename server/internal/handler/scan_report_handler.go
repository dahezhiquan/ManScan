package handler

import (
	"errors"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/errcode"
	"ManScan/server/internal/pkg/response"
	"ManScan/server/internal/service"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ExportReport creates a durable export job and returns its initial state.
func (h *scanTaskHandler) ExportReport(c *gin.Context) {
	taskID, err := parseTaskID(c.Param("id"))
	if err != nil {
		response.Fail(c, errcode.InvalidParams, err.Error())
		return
	}
	if !h.reportServiceReady(c) {
		return
	}
	task, err := h.reports.Create(c.Request.Context(), taskID)
	if err != nil {
		reportTaskError(c, err)
		return
	}
	response.SuccessWithStatus(c, http.StatusAccepted, task)
}

// ListReports returns a bounded, filtered page of export records.
func (h *scanTaskHandler) ListReports(c *gin.Context) {
	page, err := parsePositiveIntQuery(c.Query("page"), 1)
	if err != nil || page > 1000000 {
		response.Fail(c, errcode.InvalidParams, "page 必须在 1-1000000 之间")
		return
	}
	pageSize, err := parsePositiveIntQuery(c.Query("page_size"), 20)
	if err != nil || pageSize > 100 {
		response.Fail(c, errcode.InvalidParams, "page_size 必须在 1-100 之间")
		return
	}
	var scanID int64
	if raw := c.Query("scan_task_id"); raw != "" {
		scanID, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || scanID <= 0 {
			response.Fail(c, errcode.InvalidParams, "scan_task_id 必须是正整数")
			return
		}
	}
	if !h.reportServiceReady(c) {
		return
	}
	data, err := h.reports.List(c.Request.Context(), dto.ListScanReportTasksQuery{Page: page, PageSize: pageSize, ScanTaskID: scanID, TaskName: c.Query("task_name"), Status: c.Query("status")})
	if err != nil {
		reportTaskError(c, err)
		return
	}
	response.Success(c, data)
}

// GetReport returns the persisted status of one export.
func (h *scanTaskHandler) GetReport(c *gin.Context) {
	if !h.reportServiceReady(c) {
		return
	}
	data, err := h.reports.Get(c.Request.Context(), c.Param("report_id"))
	if err != nil {
		reportTaskError(c, err)
		return
	}
	response.Success(c, data)
}

// DeleteReport removes the export record and its private output directory.
func (h *scanTaskHandler) DeleteReport(c *gin.Context) {
	if !h.reportServiceReady(c) {
		return
	}
	if err := h.reports.Delete(c.Request.Context(), c.Param("report_id")); err != nil {
		reportTaskError(c, err)
		return
	}
	response.Success(c, gin.H{"id": c.Param("report_id"), "deleted": true})
}

// DownloadReport streams the completed file without regenerating the report.
func (h *scanTaskHandler) DownloadReport(c *gin.Context) {
	if !h.reportServiceReady(c) {
		return
	}
	file, err := h.reports.Download(c.Request.Context(), c.Param("report_id"))
	if err != nil {
		reportTaskError(c, err)
		return
	}
	defer func() {
		if err := file.Content.Close(); err != nil {
			c.Error(err)
		}
	}()
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": scanReportFilename(file.FileName)}))
	c.Header("Cache-Control", "no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.DataFromReader(http.StatusOK, file.Size, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", file.Content, nil)
}

func scanReportFilename(filename string) string {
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
	return string(stem) + ".docx"
}

func (h *scanTaskHandler) reportServiceReady(c *gin.Context) bool {
	if h.reports == nil {
		response.Fail(c, errcode.ServiceUnavailable, "报告导出服务暂不可用")
		return false
	}
	return true
}

func reportTaskError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrInvalidScanReportQuery):
		response.Fail(c, errcode.InvalidParams, "报告 ID 或查询条件不合法")
	case errors.Is(err, gorm.ErrRecordNotFound):
		response.Fail(c, errcode.NotFound, "扫描任务或报告不存在")
	case errors.Is(err, service.ErrScanReportFileMissing):
		response.Fail(c, errcode.NotFound, "报告文件不存在，请重新导出")
	case errors.Is(err, service.ErrScanReportNotReady):
		response.Fail(c, errcode.ServiceUnavailable, "报告尚未生成或正在删除")
	case errors.Is(err, service.ErrScanReportDeletePending):
		response.Fail(c, errcode.InternalServerError, "报告文件清理失败，后台将继续重试")
	default:
		response.Fail(c, errcode.InternalServerError, "处理报告导出任务失败")
	}
}
