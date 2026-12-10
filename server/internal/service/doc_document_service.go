package service

import (
	"context"
	"errors"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/repository"

	"gorm.io/gorm"
)

// ErrDocDocumentNotFound indicates that no article matches the title.
var ErrDocDocumentNotFound = errors.New("文章不存在")

// DocDocumentService provides access to article content.
type DocDocumentService interface {
	GetContentByTitle(ctx context.Context, query dto.DocDocumentContentQuery) (*dto.DocDocumentContentResponse, error)
}

type docDocumentService struct {
	repository repository.DocDocumentRepository
}

// NewDocDocumentService constructs the article service.
func NewDocDocumentService(repo repository.DocDocumentRepository) DocDocumentService {
	return &docDocumentService{repository: repo}
}

// GetContentByTitle returns the Markdown source for a matching article.
func (s *docDocumentService) GetContentByTitle(ctx context.Context, query dto.DocDocumentContentQuery) (*dto.DocDocumentContentResponse, error) {
	document, err := s.repository.FindByTitle(ctx, query.Title)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrDocDocumentNotFound
	}
	if err != nil {
		return nil, err
	}
	return &dto.DocDocumentContentResponse{ContentMD: document.ContentMD}, nil
}
