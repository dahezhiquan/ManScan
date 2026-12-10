package entity

// DocDocument maps the article fields used for content lookup.
type DocDocument struct {
	Title     string `gorm:"column:title"`
	ContentMD string `gorm:"column:content_md"`
}

// TableName returns the existing article table name.
func (DocDocument) TableName() string {
	return "manscan_doc_documents"
}
