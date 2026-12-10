package dto

// DocDocumentContentQuery identifies an article by title.
type DocDocumentContentQuery struct {
	Title string `form:"title" binding:"required,max=200"`
}

// DocDocumentContentResponse contains the article's Markdown source.
type DocDocumentContentResponse struct {
	ContentMD string `json:"content_md"`
}
