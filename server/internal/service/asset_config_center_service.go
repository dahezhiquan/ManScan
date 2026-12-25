package service

import (
	"context"
	"errors"
	"strings"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"

	"gorm.io/gorm"
)

type AssetConfigCenterService interface {
	Create(ctx context.Context, role string, request dto.CreateAssetConfigCenterRequest) (*dto.AssetConfigCenterListItem, error)
	List(ctx context.Context, query dto.ListAssetConfigCentersQuery) (*dto.PageResult[dto.AssetConfigCenterListItem], error)
	SmallCategoryOptions(ctx context.Context, query dto.ListAssetConfigCenterSmallCategoryOptionsQuery) (*dto.AssetConfigCenterOptions, error)
	Update(ctx context.Context, role string, itemID int64, request dto.UpdateAssetConfigCenterRequest) (*dto.AssetConfigCenterListItem, error)
	Delete(ctx context.Context, itemID int64) (*dto.DeleteAssetConfigCenterResponse, error)
}

type assetConfigCenterService struct {
	repository repository.AssetConfigCenterRepository
}

func NewAssetConfigCenterService(repo repository.AssetConfigCenterRepository) AssetConfigCenterService {
	return &assetConfigCenterService{repository: repo}
}

var ErrAssetConfigForbidden = errors.New("无权新增或编辑该分类的资产配置项")
var ErrInvalidAssetConfigCenter = errors.New("资产配置中心参数不合法")
var ErrDuplicateAssetConfigCenterItemName = errors.New("资产配置中心项名称已存在")

const (
	scanAllowlistCategory           = "scanDisabled"
	assetConfigCenterStatusEnabled  = "enabled"
	assetConfigCenterStatusDisabled = "disabled"
)

// CanEditAssetConfigs 判断当前角色是否有新增或编辑入口，具体分类在保存时校验。
func CanEditAssetConfigs(role string) bool {
	switch normalizeUserRole(role) {
	case adminUserRole, assetMaintainerRole:
		return true
	default:
		return false
	}
}

func canEditAssetConfigCategory(role, category string) bool {
	role = normalizeUserRole(role)
	return role == adminUserRole || (role == assetMaintainerRole && category == scanAllowlistCategory)
}

// Create 仅允许管理员或有对应分类权限的资产维护喵新增配置。
func (s *assetConfigCenterService) Create(ctx context.Context, role string, request dto.CreateAssetConfigCenterRequest) (*dto.AssetConfigCenterListItem, error) {
	item, err := buildAssetConfigCenterEntity(request.ItemName, request.BigCategory, request.SmallCategory, request.Status, request.Description)
	if err != nil {
		return nil, err
	}
	if !canEditAssetConfigCategory(role, item.BigCategory) {
		return nil, ErrAssetConfigForbidden
	}
	if err := ensureUniqueItemName(ctx, s.repository, item.ItemName, 0); err != nil {
		return nil, err
	}
	if err := s.repository.Create(ctx, item); err != nil {
		return nil, err
	}

	result := toAssetConfigCenterListItem(*item)
	return &result, nil
}

func (s *assetConfigCenterService) List(ctx context.Context, query dto.ListAssetConfigCentersQuery) (*dto.PageResult[dto.AssetConfigCenterListItem], error) {
	page, err := s.repository.List(ctx, query)
	if err != nil {
		return nil, err
	}

	items := make([]dto.AssetConfigCenterListItem, 0, len(page.Items))
	for _, item := range page.Items {
		items = append(items, toAssetConfigCenterListItem(item))
	}

	return &dto.PageResult[dto.AssetConfigCenterListItem]{
		Page:       page.Page,
		PageSize:   page.PageSize,
		Total:      page.Total,
		TotalPages: page.TotalPages,
		Items:      items,
	}, nil
}

func (s *assetConfigCenterService) SmallCategoryOptions(ctx context.Context, query dto.ListAssetConfigCenterSmallCategoryOptionsQuery) (*dto.AssetConfigCenterOptions, error) {
	items, err := s.repository.ListSmallCategoriesByBigCategories(ctx, query.BigCategories)
	if err != nil {
		return nil, err
	}
	return &dto.AssetConfigCenterOptions{Items: items}, nil
}

// Update 同时校验原分类和目标分类，防止通过改类操作越权。
func (s *assetConfigCenterService) Update(ctx context.Context, role string, itemID int64, request dto.UpdateAssetConfigCenterRequest) (*dto.AssetConfigCenterListItem, error) {
	if itemID <= 0 {
		return nil, ErrInvalidAssetConfigCenter
	}
	item, err := buildAssetConfigCenterEntity(request.ItemName, request.BigCategory, request.SmallCategory, request.Status, request.Description)
	if err != nil {
		return nil, err
	}
	if !canEditAssetConfigCategory(role, item.BigCategory) {
		return nil, ErrAssetConfigForbidden
	}
	item.ID = itemID
	err = s.repository.WithLockedItem(ctx, itemID, func(tx repository.AssetConfigCenterRepository, current *entity.AssetConfigCenter) error {
		if !canEditAssetConfigCategory(role, current.BigCategory) {
			return ErrAssetConfigForbidden
		}
		if err := ensureUniqueItemName(ctx, tx, item.ItemName, itemID); err != nil {
			return err
		}
		return tx.Update(ctx, item)
	})
	if err != nil {
		return nil, err
	}

	result := toAssetConfigCenterListItem(*item)
	return &result, nil
}

func (s *assetConfigCenterService) Delete(ctx context.Context, itemID int64) (*dto.DeleteAssetConfigCenterResponse, error) {
	if itemID <= 0 {
		return nil, ErrInvalidAssetConfigCenter
	}
	if _, err := s.repository.FindByID(ctx, itemID); err != nil {
		return nil, err
	}

	deletedCount, err := s.repository.Delete(ctx, itemID)
	if err != nil {
		return nil, err
	}
	return &dto.DeleteAssetConfigCenterResponse{
		ID:           itemID,
		DeletedCount: deletedCount,
	}, nil
}

func toAssetConfigCenterListItem(item entity.AssetConfigCenter) dto.AssetConfigCenterListItem {
	return dto.AssetConfigCenterListItem{
		ID:            item.ID,
		ItemName:      item.ItemName,
		BigCategory:   item.BigCategory,
		SmallCategory: item.SmallCategory,
		Status:        item.Status,
		Description:   derefString(item.Description),
	}
}

func buildAssetConfigCenterEntity(itemName, bigCategory, smallCategory, status, description string) (*entity.AssetConfigCenter, error) {
	item := &entity.AssetConfigCenter{
		ItemName:      strings.TrimSpace(itemName),
		BigCategory:   strings.TrimSpace(bigCategory),
		SmallCategory: strings.TrimSpace(smallCategory),
		Status:        normalizeAssetConfigCenterStatus(status),
		Description:   nullableTrimmedString(description),
	}
	if item.ItemName == "" || item.BigCategory == "" || item.SmallCategory == "" || !isValidAssetConfigCenterStatus(item.Status) {
		return nil, ErrInvalidAssetConfigCenter
	}
	return item, nil
}

func ensureUniqueItemName(ctx context.Context, repo repository.AssetConfigCenterRepository, itemName string, currentID int64) error {
	existing, err := repo.FindByItemName(ctx, itemName)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	if existing.ID != currentID {
		return ErrDuplicateAssetConfigCenterItemName
	}
	return nil
}

func normalizeAssetConfigCenterStatus(status string) string {
	return strings.ToLower(strings.TrimSpace(status))
}

func isValidAssetConfigCenterStatus(status string) bool {
	switch status {
	case assetConfigCenterStatusEnabled, assetConfigCenterStatusDisabled:
		return true
	default:
		return false
	}
}

func nullableTrimmedString(value string) *string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}
