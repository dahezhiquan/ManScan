package repository

import (
	"context"

	"ManScan/server/internal/model/entity"

	"gorm.io/gorm"
)

// DocDocumentRepository reads articles from the document table.
type DocDocumentRepository interface {
	FindByTitle(ctx context.Context, title string) (*entity.DocDocument, error)
}

type docDocumentRepository struct {
	db *gorm.DB
}

// NewDocDocumentRepository constructs the article repository.
func NewDocDocumentRepository(db *gorm.DB) DocDocumentRepository {
	return &docDocumentRepository{db: db}
}

// FindByTitle reads the Markdown of the most recently updated matching article.
func (r *docDocumentRepository) FindByTitle(ctx context.Context, title string) (*entity.DocDocument, error) {
	var document entity.DocDocument
	err := r.db.WithContext(ctx).
		Select("content_md").
		Where("title = ?", title).
		Order("updated_at DESC, id DESC").
		Take(&document).Error
	if err != nil {
		return nil, err
	}
	return &document, nil
}
