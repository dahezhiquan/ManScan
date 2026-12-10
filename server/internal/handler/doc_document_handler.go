package handler

import (
	"errors"
	"strings"
	"unicode/utf8"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/errcode"
	"ManScan/server/internal/pkg/response"
	"ManScan/server/internal/service"

	"github.com/gin-gonic/gin"
)

// DocDocumentHandler handles article content requests.
type DocDocumentHandler interface {
	GetContentByTitle(c *gin.Context)
}

type docDocumentHandler struct {
	service service.DocDocumentService
}

// NewDocDocumentHandler constructs the article handler.
func NewDocDocumentHandler(documentService service.DocDocumentService) DocDocumentHandler {
	return &docDocumentHandler{service: documentService}
}

// GetContentByTitle returns an article's Markdown in the standard JSON envelope.
func (h *docDocumentHandler) GetContentByTitle(c *gin.Context) {
	var query dto.DocDocumentContentQuery
	if err := c.ShouldBindQuery(&query); err != nil || !utf8.ValidString(query.Title) || strings.TrimSpace(query.Title) == "" {
		response.Fail(c, errcode.InvalidParams, "title 必须是 1-200 个字符的非空标题")
		return
	}

	data, err := h.service.GetContentByTitle(c.Request.Context(), query)
	switch {
	case errors.Is(err, service.ErrDocDocumentNotFound):
		response.Fail(c, errcode.NotFound, "文章不存在")
	case err != nil:
		response.Fail(c, errcode.InternalServerError, "获取文章正文失败")
	default:
		response.Success(c, data)
	}
}
