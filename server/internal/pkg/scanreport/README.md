# 扫描任务 Word 报告

`template.docx` 基于 `docs/度小满漏洞报告模板.docx` 空白模板及原报告版式制作，保留原有样式、章节、页码域和目录域，移除原资产、漏洞实例、图表及作者元数据。模板随二进制嵌入，不依赖部署目录；重命名 `docs` 中的文件不会影响导出。修改空白模板的内容或版式时，需要同步调整本目录中的 `template.docx` 并重新构建服务端，才会影响生成的报告。

模板 ZIP 中 `word/document.xml` 和 `word/header1.xml` 使用 Go `text/template`：所有动态文本必须使用 `{{x .Field}}` 编码；表格行及详情块用 `{{range .Field}}` / `{{end}}` 重复。目录域的提示缓存会在导出时替换为模板全部章节，Word 打开时仍可按实际分页更新目录页码。禁止对漏洞内容调用模板解析，禁止添加不经 `x` 的动态 XML。字段定义见 `model/dto/scan_report.go`。

`word/media/chart0.png`、`chart1.png`、`chart2.png` 在导出时按当前统计生成；模板只保存图片关系和显示位置，不存储历史图表。每张图同时展示环形占比与排名条形对比，颜色顺序对应相邻表格行；漏洞类型图保留前五类并将余项合并为“其他”。空数据生成灰色环形图和零值条形轨道。

修改模板后运行 `go test ./server/internal/pkg/scanreport -run TestScanReport`（仓库根目录），检查 XML、资源关系、动态文本转义、多条详情、取消与写入失败。完整接口定向测试见 `server/internal/{repository,service,handler,api}/scan_report*test.go`。

报告生成由 `service/scan_report_task_service.go` 和 `scan_report_task_worker.go` 管理：创建 API 先入库排队，后台将本包输出写入 `data/scan-reports/<报告ID>/`，完成后提供受鉴权的下载接口。运行中删除会撤销租约并清理目录，生成器不得重建已删除的任务目录。完整接口、状态、数据库初始化与多实例存储要求见 `server/API.md` 的“扫描任务漏洞报告导出”。
