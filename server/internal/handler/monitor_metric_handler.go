package handler

import (
	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/errcode"
	"ManScan/server/internal/pkg/response"
	"ManScan/server/internal/service"
	"errors"

	"github.com/gin-gonic/gin"
)

// MonitorMetricHandler 定义资源监控指标接口。
type MonitorMetricHandler interface {
	List(c *gin.Context)
	History(c *gin.Context)
}

// History validates a bounded page request and delegates database reads to the service.
func (h *monitorMetricHandler) History(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var query dto.MonitorHistoryQuery
	_, hasLimit := c.GetQuery("limit")
	if err := c.ShouldBindQuery(&query); err != nil || (hasLimit && query.Limit == 0) {
		response.Fail(c, errcode.InvalidParams, "监控历史参数无效，请检查时间范围、cursor 和 limit（1–100）")
		return
	}
	data, err := h.service.History(c.Request.Context(), query)
	if errors.Is(err, service.ErrMonitorHistoryParams) {
		response.Fail(c, errcode.InvalidParams, "监控历史参数无效，请检查时间范围、cursor 和 limit（1–100）")
		return
	}
	if err != nil {
		response.Fail(c, errcode.ServiceUnavailable, "获取监控历史失败，请稍后重试")
		return
	}
	response.Success(c, data)
}

type monitorMetricHandler struct{ service service.MonitorMetricService }

// NewMonitorMetricHandler 注入实时指标服务。
func NewMonitorMetricHandler(svc service.MonitorMetricService) MonitorMetricHandler {
	return &monitorMetricHandler{service: svc}
}

// List 返回统一格式的指标列表，不接受客户端指定采集路径。
func (h *monitorMetricHandler) List(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	data, err := h.service.List(c.Request.Context())
	if err != nil {
		response.Fail(c, errcode.ServiceUnavailable, "获取监控指标失败，请稍后重试")
		return
	}
	response.Success(c, data)
}
