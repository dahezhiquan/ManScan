package entity

import "time"

// AssetDomainScreenshot stores one captured image and its asset identity.
type AssetDomainScreenshot struct {
	ID          int64     `gorm:"column:id;primaryKey;autoIncrement;index:idx_screenshot_domain_capture,priority:3"`
	Domain      string    `gorm:"column:domain;type:varchar(2048);not null;index:idx_screenshot_domain_capture,length:191,priority:1"`
	CapturedAt  time.Time `gorm:"column:captured_at;precision:6;not null;index:idx_screenshot_domain_capture,priority:2"`
	ContentType string    `gorm:"column:content_type;type:varchar(32);not null"`
	ImageSize   int64     `gorm:"column:image_size;not null"`
	ImageBase64 string    `gorm:"column:image_base64;type:longtext;not null"`
	// Legacy rows remain NULL; new captures use a domain-and-content digest for atomic deduplication.
	DedupKey *string `gorm:"column:dedup_key;type:char(64);uniqueIndex:uk_screenshot_dedup" json:"-"`
}

// TableName returns the screenshot history table.
func (AssetDomainScreenshot) TableName() string { return "manscan_asset_domain_screenshots" }
