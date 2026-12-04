package job_handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	eipAPIPath    = "/vnetadmin/api/eip/instance/list"
	eipPageSize   = 500
	eipMaxBody    = 8 << 20
	eipMaxRecords = 100000
)

type eipListRequest struct {
	PageNo   int      `json:"pageNo"`
	PageSize int      `json:"pageSize"`
	Order    string   `json:"order"`
	OrderBy  string   `json:"orderBy"`
	Region   []string `json:"region"`
}

type eipListResponse struct {
	Success bool `json:"success"`
	Data    []struct {
		ID  string `json:"id"`
		EIP string `json:"eip"`
	} `json:"data"`
	Page struct {
		TotalCount *int `json:"totalCount"`
		PageNo     int  `json:"pageNo"`
		PageSize   int  `json:"pageSize"`
	} `json:"page"`
}

type eipClient struct {
	endpoint      string
	token         string
	httpClient    *http.Client
	beforeRequest func(context.Context) error
}

// endpoint 由服务端平台配置构造，任务 JSON 不能控制请求地址。
func newEIPClient(endpoint, token string) (*eipClient, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.Path != eipAPIPath || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("EIP 列表接口必须为 HTTP(S) 完整地址，不能包含凭据、查询参数或片段")
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("请为 EIP 平台配置有效的数据库 API Key（不含 Bearer 前缀）")
	}
	return &eipClient{
		endpoint: u.String(), token: token,
		httpClient: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

func (c *eipClient) list(ctx context.Context, page int) (_ *eipListResponse, err error) {
	if c.beforeRequest != nil {
		if err := c.beforeRequest(ctx); err != nil {
			return nil, err
		}
	}
	body, err := json.Marshal(eipListRequest{PageNo: page, PageSize: eipPageSize, Order: "desc", OrderBy: "createTime", Region: []string{"hb-fsg"}})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("构建 EIP 请求失败")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	response, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("EIP 请求失败或超时")
	}
	defer func() {
		if closeErr := response.Body.Close(); err == nil && closeErr != nil {
			err = errors.New("关闭 EIP 响应失败")
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("EIP 接口返回 HTTP %d", response.StatusCode)
	}
	body, err = io.ReadAll(io.LimitReader(response.Body, eipMaxBody+1))
	if err != nil {
		return nil, errors.New("读取 EIP 响应失败")
	}
	if len(body) > eipMaxBody {
		return nil, errors.New("EIP 响应超过大小上限")
	}
	var result eipListResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, errors.New("EIP 接口返回无效 JSON")
	}
	if !result.Success {
		return nil, errors.New("EIP 接口返回业务失败")
	}
	return &result, nil
}
